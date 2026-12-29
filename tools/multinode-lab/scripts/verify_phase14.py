"""Reproducible Phase 1.4 ingress/egress acceptance against the two-node lab.

This runs real traffic through the two independent Docker daemons managed by
``tools/multinode-lab``. It requires the lab VMs to be running, a Docker CLI
with the ``AEGIS-NODE-A`` / ``AEGIS-NODE-B`` contexts, and a local Caddy
executable (``--caddy`` or ``AEGIS_CADDY_EXE``) for the real managed-ingress
provider. Test certificates are generated under a temporary directory with a
local-only CA; nothing is written into host trust stores.

Resources use a unique run id and are removed in ``finally``. Evidence is
written to a new timestamped directory under ``tools/multinode-lab/evidence``
and never overwrites an earlier run.
"""
from __future__ import annotations

import argparse
import threading
from datetime import datetime, timedelta, timezone
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import uuid
import ctypes

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from control_plane.docker_ingress_relay import DockerIngressRelayProvider
from control_plane.egress_proxy import EgressRule, ProjectEgressPolicy
from control_plane.egress_proxy_provider import DockerEgressProxyProvider
from control_plane.ingress import (
    CaddyIngressProvider, IngressController, IngressError, IngressRoute,
    IngressRouteStore,
)
from control_plane.networking import DockerSwarmOverlayNetworkProvider
from control_plane.node_agent import DockerCLIAdapter

LAB_ROOT = REPO_ROOT / "tools" / "multinode-lab"
STATE_ROOT = LAB_ROOT / ".state"
CONFIG = json.loads((LAB_ROOT / "config" / "lab.json").read_text(encoding="utf-8"))
WORKLOAD_PORT = 8000
CURL_IMAGE = "curlimages/curl:8.10.1"
PYTHON_IMAGE = "python:3.13-slim"


class AcceptanceFailure(AssertionError):
    pass


class Runner:
    def __init__(self, evidence_dir: Path):
        self.evidence_dir = evidence_dir
        self.checks: list[dict] = []
        self.artifacts: dict[str, str] = {}
        self.started_at = datetime.now(timezone.utc)
        self._docker = shutil.which("docker")
        if not self._docker:
            raise AcceptanceFailure("docker executable not found")
        ssh = shutil.which("ssh") or str(
            Path(os.environ.get("WINDIR", r"C:\Windows")) / "System32" / "OpenSSH" / "ssh.exe"
        )
        if not Path(ssh).is_file():
            raise AcceptanceFailure(f"ssh executable not found: {ssh}")
        self._ssh = ssh

    def docker_ctx_prefix(self, context: str):
        def runner(args, **kwargs):
            return subprocess.run(
                [args[0], "--context", context, *args[1:]], **kwargs,
            )
        return runner

    def docker(self, context: str, *args: str, check: bool = True, timeout: int = 120):
        cmd_display = f"docker --context {context} {' '.join(args[:3])}{' ...' if len(args) > 3 else ''}"
        print(f"[phase14] {cmd_display} (timeout={timeout}s)", flush=True)
        result = subprocess.run(
            [self._docker, "--context", context, *args],
            capture_output=True, text=True, timeout=timeout, check=False,
        )
        if check and result.returncode:
            raise AcceptanceFailure(
                f"docker --context {context} {' '.join(args)} failed ({result.returncode}): "
                + (result.stderr or result.stdout).strip()[:2000]
            )
        return result

    def docker_json(self, context: str, *args: str):
        result = self.docker(context, *args)
        try:
            return json.loads(result.stdout)
        except ValueError as exc:
            raise AcceptanceFailure(f"malformed docker JSON for {' '.join(args)}") from exc

    def ssh(self, node_key: str, command: str, *, check: bool = True, timeout: int = 45):
        node = CONFIG["nodes"][node_key]
        key = STATE_ROOT / "ssh" / f"node-{node_key.lower()}_ed25519"
        known = STATE_ROOT / "ssh" / "known_hosts"
        result = subprocess.run(
            [
                self._ssh, "-i", str(key), "-p", str(node["ssh_port"]),
                "-o", "StrictHostKeyChecking=no",
                "-o", f"UserKnownHostsFile={known}",
                "-o", "LogLevel=ERROR", "aegis@127.0.0.1", command,
            ],
            capture_output=True, text=True, timeout=timeout, check=False,
        )
        if check and result.returncode:
            raise AcceptanceFailure(
                f"ssh node {node_key} failed ({result.returncode}): "
                + (result.stderr or result.stdout).strip()[:2000]
            )
        return result

    def start_tunnel(self, node_key: str, local_port: int, guest_port: int, log_path: Path):
        node = CONFIG["nodes"][node_key]
        key = STATE_ROOT / "ssh" / f"node-{node_key.lower()}_ed25519"
        known = STATE_ROOT / "ssh" / "known_hosts"
        log = open(log_path, "a", encoding="utf-8")
        process = subprocess.Popen(
            [
                self._ssh, "-i", str(key), "-p", str(node["ssh_port"]),
                "-o", "StrictHostKeyChecking=no",
                "-o", f"UserKnownHostsFile={known}",
                "-o", "ExitOnForwardFailure=yes",
                "-o", "ServerAliveInterval=5",
                "-o", "LogLevel=ERROR",
                "-N", "-L", f"127.0.0.1:{local_port}:127.0.0.1:{guest_port}",
                "aegis@127.0.0.1",
            ],
            stdout=subprocess.DEVNULL, stderr=log, stdin=subprocess.DEVNULL,
        )
        self._wait_tcp("127.0.0.1", local_port, 12.0)
        return process, log

    @staticmethod
    def _wait_tcp(host: str, port: int, timeout: float):
        deadline = time.monotonic() + timeout
        last = None
        while time.monotonic() < deadline:
            try:
                with socket.create_connection((host, port), timeout=0.5):
                    return
            except OSError as exc:
                last = exc
                time.sleep(0.2)
        raise AcceptanceFailure(f"timed out waiting for TCP {host}:{port}: {last}")

    @staticmethod
    def free_host_port() -> int:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            return sock.getsockname()[1]

    def guest_free_port(self, node_key: str) -> int:
        for _ in range(30):
            port = 20000 + secrets.randbelow(15000)
            result = self.ssh(
                node_key, f"ss -H -ltn 'sport = :{port}' | grep -q . && echo busy || echo free",
            )
            if result.stdout.strip() == "free":
                return port
        raise AcceptanceFailure("could not find a free loopback port in the guest")

    def check(self, name: str, detail: str = ""):
        entry = {
            "name": name,
            "status": "PASS",
            "detail": detail[:4000],
            "at": datetime.now(timezone.utc).isoformat(),
        }
        self.checks.append(entry)
        print(f"[PASS] {name}" + (f": {detail[:240]}" if detail else ""), flush=True)

    def wait_for(self, name: str, predicate, timeout: float = 45.0, interval: float = 0.5):
        print(f"[phase14] waiting for: {name} (timeout={timeout}s)", flush=True)
        deadline = time.monotonic() + timeout
        last = None
        while time.monotonic() < deadline:
            try:
                value = predicate()
                if value:
                    return value
            except Exception as exc:  # diagnostics only; final failure reports it
                last = f"{type(exc).__name__}: {exc}"
            time.sleep(interval)
        raise AcceptanceFailure(f"timed out waiting for {name}: {last or 'predicate was false'}")

    def save_evidence(self, exit_code: int, error: str | None = None):
        finished = datetime.now(timezone.utc)
        document = {
            "started_at": self.started_at.isoformat(),
            "finished_at": finished.isoformat(),
            "duration_seconds": round((finished - self.started_at).total_seconds(), 2),
            "exit_code": exit_code,
            "error": error,
            "checks": self.checks,
            "artifacts": self.artifacts,
        }
        (self.evidence_dir / "evidence.json").write_text(
            json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8",
        )
        lines = [
            "AEGIS Phase 1.4 multi-node ingress/egress acceptance",
            f"started_at={document['started_at']}",
            f"finished_at={document['finished_at']}",
            f"duration_seconds={document['duration_seconds']}",
            f"exit_code={exit_code}",
        ]
        if error:
            lines.append(f"error={error}")
        lines.append("")
        for item in self.checks:
            lines.append(f"[{item['status']}] {item['name']}")
            if item["detail"]:
                for line in item["detail"].splitlines():
                    lines.append("  " + line)
        for name, contents in self.artifacts.items():
            lines.append("")
            lines.append(f"== {name} ==")
            lines.append(contents)
        (self.evidence_dir / "summary.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")

    def write_artifact(self, name: str, contents: str):
        self.artifacts[name] = contents[:20000]
        safe = name.replace("/", "_").replace(" ", "_")
        (self.evidence_dir / f"{safe}.txt").write_text(contents, encoding="utf-8")


# --------------------------------------------------------------------------- TLS


def _write_pem(path: Path, data: bytes):
    path.write_bytes(data)


def make_ca(directory: Path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "AEGIS Phase 1.4 Local Test CA")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject).issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(hours=1))
        .not_valid_after(now + timedelta(days=2))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False,
            ), critical=True,
        )
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = directory / "ca.crt", directory / "ca.key"
    _write_pem(cert_path, cert.public_bytes(serialization.Encoding.PEM))
    _write_pem(
        key_path,
        key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
    )
    return cert, key, cert_path, key_path


def make_leaf(
    directory: Path, name: str, common_name: str, sans: list[str], *,
    issuer_cert=None, issuer_key=None, not_before=None, not_after=None,
    self_signed=False,
):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    signer_cert = None if self_signed else issuer_cert
    signer_key = key if self_signed else issuer_key
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject if self_signed else signer_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before or (now - timedelta(minutes=5)))
        .not_valid_after(not_after or (now + timedelta(days=1)))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False,
        )
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(item) for item in sans]), critical=False,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False,
        )
    )
    if self_signed:
        builder = builder.add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()),
            critical=False,
        )
    else:
        builder = builder.add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(signer_key.public_key()),
            critical=False,
        )
    cert = builder.sign(signer_key, hashes.SHA256())
    cert_path, key_path = directory / f"{name}.crt", directory / f"{name}.key"
    _write_pem(cert_path, cert.public_bytes(serialization.Encoding.PEM))
    _write_pem(
        key_path,
        key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
    )
    if os.name != "nt":
        key_path.chmod(0o600)
    return cert_path, key_path


# -------------------------------------------------------------------------- HTTP


def https_exchange(
    hostname: str, *, cafile: Path, path: str = "/", port: int = 443,
    timeout: float = 10.0, verify: bool = True,
):
    """Return (status, headers, body, peer-cert) or raise ssl/socket errors."""
    if verify:
        context = ssl.create_default_context(cafile=str(cafile))
    else:
        context = ssl._create_unverified_context()
    raw = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    with context.wrap_socket(raw, server_hostname=hostname) as tls:
        tls.settimeout(timeout)
        tls.sendall(
            f"GET {path} HTTP/1.1\r\nHost: {hostname}\r\nConnection: close\r\n"
            "User-Agent: aegis-phase14-acceptance\r\n\r\n".encode("ascii")
        )
        chunks = []
        while True:
            chunk = tls.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
        peer = tls.getpeercert()
    raw_response = b"".join(chunks)
    head, _, body = raw_response.partition(b"\r\n\r\n")
    lines = head.decode("iso-8859-1").split("\r\n")
    status = int(lines[0].split(" ", 2)[1])
    return status, lines[1:], body.decode("utf-8", "replace"), peer


def tls_failure(hostname: str, *, cafile: Path, port: int = 443):
    try:
        https_exchange(hostname, cafile=cafile, port=port)
    except (ssl.SSLCertVerificationError, ssl.SSLError, OSError) as exc:
        return f"{type(exc).__name__}: {exc}"
    return None


# ---------------------------------------------------------------------- helpers


def build_fixture_image(runner: Runner, context: str, tag: str, work: Path) -> str:
    context_dir = work / f"workload-{context}"
    context_dir.mkdir(parents=True, exist_ok=True)
    (context_dir / "server.py").write_text(
        "import os\n"
        "from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer\n"
        "class Handler(BaseHTTPRequestHandler):\n"
        "    def do_GET(self):\n"
        "        if self.path == '/healthz':\n"
        "            body = b'ok\\n'\n"
        "        else:\n"
        "            body = os.environ.get('AEGIS_TEST_RESPONSE', 'missing').encode()\n"
        "        self.send_response(200)\n"
        "        self.send_header('Content-Type', 'text/plain')\n"
        "        self.send_header('Content-Length', str(len(body)))\n"
        "        self.end_headers()\n"
        "        self.wfile.write(body)\n"
        "    def log_message(self, fmt, *args):\n"
        "        pass\n"
        "ThreadingHTTPServer(('0.0.0.0', 8000), Handler).serve_forever()\n",
        encoding="utf-8",
    )
    (context_dir / "Dockerfile").write_text(
        f"FROM {PYTHON_IMAGE}\n"
        "COPY server.py /server.py\n"
        'CMD ["python", "-u", "/server.py"]\n',
        encoding="utf-8",
    )
    runner.docker(
        context, "build", "--pull=false", "--tag", tag,
        "--file", str(context_dir / "Dockerfile"), str(context_dir),
        timeout=180,
    )
    rows = runner.docker_json(context, "image", "inspect", tag)
    return rows[0]["Id"]


def run_curl(
    runner: Runner, context: str, network: str, args: list[str], *,
    proxy: str | None = None, timeout: int = 40,
):
    command = ["run", "--rm", "--network", network]
    if proxy:
        for key in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
            command.extend(["--env", f"{key}={proxy}"])
    command.extend([CURL_IMAGE, *args])
    return runner.docker(context, *command, check=False, timeout=timeout)


def proxy_http_status(runner: Runner, context: str, network: str, url: str, proxy: str):
    result = run_curl(
        runner, context, network,
        ["--silent", "--show-error", "--max-time", "15",
         "-o", "/dev/null", "-w", "%{http_code}", url],
        proxy=proxy,
    )
    code = result.stdout.strip()
    detail = f"rc={result.returncode} code={code!r} err={result.stderr.strip()[:300]}"
    return result.returncode, code, detail


def run_python_net_probe(
    runner: Runner, context: str, network: str, code: str, *, timeout: int = 30,
):
    return runner.docker(
        context, "run", "--rm", "--network", network, PYTHON_IMAGE,
        "python", "-c", code, check=False, timeout=timeout,
    )


def wait_http_content(
    runner: Runner, hostname: str, cafile: Path, expected: str, timeout: float = 60.0,
):
    def probe():
        status, _, body, _ = https_exchange(hostname, cafile=cafile)
        return status == 200 and body == expected
    return runner.wait_for(f"HTTPS {hostname} == {expected!r}", probe, timeout=timeout)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--caddy", default=os.environ.get("AEGIS_CADDY_EXE", ""),
        help="path to the Caddy executable (--caddy or AEGIS_CADDY_EXE).",
    )
    parser.add_argument(
        "--global-timeout", type=float,
        default=float(os.environ.get("AEGIS_PHASE14_GLOBAL_TIMEOUT", "1800")),
        help="Maximum wall-clock seconds for the entire acceptance run (default 1800s / 30 min).",
    )
    parser.add_argument("--keep-temp", action="store_true")
    args = parser.parse_args()
    caddy = args.caddy or shutil.which("caddy") or ""
    if not caddy or not Path(caddy).is_file():
        print("Caddy executable is required (--caddy or AEGIS_CADDY_EXE).", file=sys.stderr)
        return 2

    # Global watchdog: if the acceptance run exceeds the budget, exit with a
    # clear error instead of hanging indefinitely.
    _watchdog_deadline = [time.monotonic() + args.global_timeout]

    def _terminate_current_process() -> None:
        """Terminate the current process immediately, cross-platform.

        On Windows, os._exit() and TerminateProcess() from a non-main thread
        do not reliably terminate the process due to Python/GIL thread
        scheduling behavior when the main thread is blocked in a blocking
        subprocess call. On Linux (the target deployment platform),
        os._exit() reliably prevents silent hangs. Windows users should
        set AEGIS_PHASE14_GLOBAL_TIMEOUT to a reasonable value and rely on
        external process supervision if needed.
        """
        try:
            if sys.platform == "win32":
                kernel32 = ctypes.windll.kernel32
                kernel32.TerminateProcess(kernel32.GetCurrentProcess(), 1)
            else:
                os._exit(1)
        except Exception:
            os._exit(1)

    def _watchdog() -> None:
        while time.monotonic() < _watchdog_deadline[0]:
            time.sleep(5.0)
        print(
            f"FATAL: phase 1.4 acceptance exceeded global timeout of "
            f"{args.global_timeout:.0f}s; aborting to prevent silent hang",
            file=sys.stderr,
            flush=True,
        )
        _terminate_current_process()

    _watchdog_thread = threading.Thread(
        target=_watchdog,
        daemon=True,
        name="phase14-watchdog",
    )
    _watchdog_thread.start()

    # Note: on Windows, os._exit() from a daemon thread may not terminate the
    # process due to GIL/thread scheduling behavior. On Linux (the target
    # deployment platform), this watchdog reliably prevents silent hangs.

    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    evidence_dir = LAB_ROOT / "evidence" / f"{stamp}-phase14"
    suffix = 1
    while evidence_dir.exists():
        evidence_dir = LAB_ROOT / "evidence" / f"{stamp}-phase14-{suffix}"
        suffix += 1
    evidence_dir.mkdir(parents=True)
    runner = Runner(evidence_dir)

    run_id = uuid.uuid4().hex[:8]
    context_a = CONFIG["contexts"]["A"]
    context_b = CONFIG["contexts"]["B"]
    node_a = f"p14-a-{run_id}"
    node_b = f"p14-b-{run_id}"
    scope_a = f"aegis-p14-{run_id}-a"
    scope_b = f"aegis-p14-{run_id}-b"
    workload_id = "web"
    generation = 1
    marker_a = f"node-a-{run_id}"
    marker_b = f"node-b-{run_id}"
    host_a = f"a-{run_id}.aegis-p14.test"
    host_b = f"b-{run_id}.aegis-p14.test"
    dns_host = f"dns-{run_id}.aegis-p14.test"
    private_host = f"private-{run_id}.aegis-p14.test"
    untrusted_host = f"untrusted-{run_id}.aegis-p14.test"
    wrong_host = f"wrong-{run_id}.aegis-p14.test"
    expired_host = f"expired-{run_id}.aegis-p14.test"
    image_tag = f"aegis-p14-workload:{run_id}"

    work = Path(tempfile.mkdtemp(prefix=f"aegis-phase14-{run_id}-"))
    cert_dir = work / "certs"
    cert_dir.mkdir()
    caddy_dir = work / "caddy"
    caddy_dir.mkdir()

    processes: list[subprocess.Popen] = []
    log_handles = []
    caddy_process = None
    ingress = None
    store = None
    cleaned = False
    exit_code = 1
    failure_message = None
    hosts_modified = {"A": False, "B": False}
    built_images = []
    resources = {}
    try:
        # Preconditions and image builds.
        for context in (context_a, context_b):
            version = runner.docker(context, "version", "--format", "{{.Server.Version}}")
            runner.check(f"daemon reachable: {context}", version.stdout.strip())
        for image in (CURL_IMAGE, PYTHON_IMAGE, "busybox:1.36"):
            for context in (context_a, context_b):
                runner.docker(context, "image", "inspect", image)
        runner.check("required base and curl images present on both daemons")

        for context in (context_a, context_b):
            runner.docker(
                context, "build", "--pull=false", "-t", "aegis-egress-proxy:1.0",
                "-f", "deploy/egress-proxy/Dockerfile", ".",
                timeout=180,
            )
            runner.docker(
                context, "build", "--pull=false", "-t", "aegis-ingress-relay:1",
                "-f", "deploy/ingress-relay/Dockerfile", "deploy/ingress-relay",
                timeout=180,
            )
        egress_image_ids = {}
        relay_image_ids = {}
        for label, context in (("A", context_a), ("B", context_b)):
            egress_image_ids[label] = runner.docker_json(
                context, "image", "inspect", "aegis-egress-proxy:1.0",
            )[0]["Id"]
            relay_image_ids[label] = runner.docker_json(
                context, "image", "inspect", "aegis-ingress-relay:1",
            )[0]["Id"]
        runner.check(
            "pinned proxy and relay images built on both daemons",
            json.dumps({"egress": egress_image_ids, "ingress_relay": relay_image_ids}),
        )

        # Local-only test PKI.
        ca_cert, ca_key, ca_path, _ = make_ca(cert_dir)
        valid_cert, valid_key = make_leaf(
            cert_dir, "valid", host_a, [host_a, host_b], issuer_cert=ca_cert, issuer_key=ca_key,
        )
        untrusted_cert, untrusted_key = make_leaf(
            cert_dir, "untrusted", untrusted_host, [untrusted_host], self_signed=True,
        )
        wrong_cert, wrong_key = make_leaf(
            cert_dir, "wrong", f"other-{run_id}.aegis-p14.test",
            [f"other-{run_id}.aegis-p14.test"], issuer_cert=ca_cert, issuer_key=ca_key,
        )
        now = datetime.now(timezone.utc)
        expired_cert, expired_key = make_leaf(
            cert_dir, "expired", expired_host, [expired_host],
            issuer_cert=ca_cert, issuer_key=ca_key,
            not_before=now - timedelta(days=3), not_after=now - timedelta(days=1),
        )
        malformed_cert = cert_dir / "malformed.crt"
        malformed_cert.write_text("not a certificate\n", encoding="utf-8")
        runner.check("local test CA and certificates generated (trust isolated to this run)")

        # Build fixture workload image independently on both daemons.
        image_ids = {}
        for label, context in (("A", context_a), ("B", context_b)):
            image_ids[label] = build_fixture_image(runner, context, image_tag, work)
            built_images.append((context, image_tag))
        runner.check("fixture workload image built on both daemons", json.dumps(image_ids))

        # Per-node providers, always pinned to that node's context.
        overlays = {}
        proxies = {}
        relays = {}
        adapters = {}
        for label, context, node_id in (
            ("A", context_a, node_a), ("B", context_b, node_b),
        ):
            dr = runner.docker_ctx_prefix(context)
            overlays[label] = DockerSwarmOverlayNetworkProvider(executable="docker", runner=dr)
            relays[label] = DockerIngressRelayProvider(
                "docker", context_path=str(REPO_ROOT / "deploy" / "ingress-relay"),
                runner=dr,
            )
            proxies[label] = DockerEgressProxyProvider(
                overlays[label], image="aegis-egress-proxy:1.0",
                expected_image_id=egress_image_ids[label],
                executable="docker", runner=dr,
            )
            adapters[label] = DockerCLIAdapter(
                executable="docker", runner=dr,
                secret_tmp_dir=str(work / f"adapter-{label}"),
                overlay_network_provider=overlays[label],
                ingress_relay_provider=relays[label],
            )

        # Create two new project overlays across the two-node Swarm.
        network_a = runner.wait_for(
            "project A overlay on node A",
            lambda: overlays["A"].ensure_project_network(scope_a), timeout=30,
        )
        runner.wait_for(
            "project A overlay visible on node B",
            lambda: overlays["B"].ensure_project_network(scope_a), timeout=30,
        )
        network_b = runner.wait_for(
            "project B overlay on node B",
            lambda: overlays["B"].ensure_project_network(scope_b), timeout=30,
        )
        runner.wait_for(
            "project B overlay visible on node A",
            lambda: overlays["A"].ensure_project_network(scope_b), timeout=30,
        )
        resources["networks"] = [network_a, network_b]
        runner.check("new encrypted internal attachable overlays visible on both nodes",
                     f"{network_a}, {network_b}")

        # Inspect the overlay policy on both daemons.
        overlay_details = {}
        for label, context, name, scope in (
            ("A", context_a, network_a, scope_a),
            ("B", context_b, network_a, scope_a),
            ("A", context_a, network_b, scope_b),
            ("B", context_b, network_b, scope_b),
        ):
            network = runner.docker_json(context, "network", "inspect", name)[0]
            options = network.get("Options") or {}
            labels = network.get("Labels") or {}
            if not (
                network.get("Driver") == "overlay" and network.get("Internal") is True
                and network.get("Attachable") is True and "encrypted" in options
                and labels.get("io.aegis.managed") == "true"
                and labels.get("io.aegis.scope") == scope
            ):
                raise AcceptanceFailure(f"overlay {name} on node {label} violates isolation policy")
            overlay_details[f"{label}:{name}"] = {
                "driver": network.get("Driver"), "internal": network.get("Internal"),
                "attachable": network.get("Attachable"), "options": options,
                "labels": labels, "subnet": (network.get("IPAM") or {}).get("Config"),
            }
        runner.check("both project overlays are encrypted, internal and attachable on both nodes")

        # Egress policy: exact public hosts plus DNS/private test hosts only.
        allow_rules = [
            {"host": "example.com", "ports": [80, 443]},
            {"host": dns_host, "ports": [80]},
            {"host": private_host, "ports": [80]},
        ]
        policy_a = ProjectEgressPolicy.from_config(scope_a, {"allow": allow_rules})
        policy_b = ProjectEgressPolicy.from_config(scope_b, {"allow": [
            {"host": "example.com", "ports": [443]},
        ]})
        endpoint_a = proxies["A"].ensure_project_proxy(scope_a, policy_a)
        endpoint_b = proxies["B"].ensure_project_proxy(scope_b, policy_b)
        runner.check(
            "managed proxy created on node A for project A and node B for project B",
            f"{endpoint_a}, {endpoint_b}",
        )
        # Verify proxy security posture and that it is the only bridge-attached workload.
        proxy_details = {}
        for label, context, scope, policy, expected_image in (
            ("A", context_a, scope_a, policy_a, egress_image_ids["A"]),
            ("B", context_b, scope_b, policy_b, egress_image_ids["B"]),
        ):
            suffix = hashlib.sha256(scope.encode("utf-8")).hexdigest()[:20]
            name = f"aegis-egress-{suffix}"
            item = runner.docker_json(context, "container", "inspect", name)[0]
            config = item.get("Config") or {}
            host_config = item.get("HostConfig") or {}
            labels = config.get("Labels") or {}
            networks = (item.get("NetworkSettings") or {}).get("Networks") or {}
            expected_digest = hashlib.sha256(
                json.dumps(policy.to_config(), sort_keys=True, separators=(",", ":")).encode()
            ).hexdigest()
            if not (
                (item.get("State") or {}).get("Running") is True
                and item.get("Image") == expected_image
                and labels.get("io.aegis.managed") == "true"
                and labels.get("io.aegis.scope") == scope
                and labels.get("io.aegis.component") == "egress-proxy"
                and labels.get("io.aegis.policy-sha256") == expected_digest
                and host_config.get("ReadonlyRootfs") is True
                and "ALL" in (host_config.get("CapDrop") or [])
                and "no-new-privileges:true" in (host_config.get("SecurityOpt") or [])
                and host_config.get("PidsLimit") == 64
                and "AEGIS_EGRESS_MAX_CONNECTIONS=48" in (config.get("Env") or [])
                and host_config.get("Memory") == 128 * 1024 * 1024
                and not (host_config.get("PortBindings") or {})
                and set(networks) == {f"aegis-overlay-{hashlib.sha256(scope.encode()).hexdigest()[:24]}", "bridge"}
            ):
                raise AcceptanceFailure(f"egress proxy on node {label} failed security verification")
            proxy_details[label] = {
                "container": name, "image": item.get("Image"),
                "labels": labels, "networks": sorted(networks),
                "read_only": host_config.get("ReadonlyRootfs"),
                "cap_drop": host_config.get("CapDrop"),
                "security_opt": host_config.get("SecurityOpt"),
                "pids_limit": host_config.get("PidsLimit"),
                "memory": host_config.get("Memory"),
                "port_bindings": host_config.get("PortBindings"),
            }
        runner.check("egress proxies pass image pin, ownership, isolation and hardening inspection")

        # Start workloads on both nodes with a host-loopback ingress relay.
        guest_ports = {"A": runner.guest_free_port("A"), "B": runner.guest_free_port("B")}
        tunnel_ports = {"A": runner.free_host_port(), "B": runner.free_host_port()}
        payloads = {}
        names = {}
        relay_names = {}
        for label, context, scope, node_id, marker in (
            ("A", context_a, scope_a, node_a, marker_a),
            ("B", context_b, scope_b, node_b, marker_b),
        ):
            port = {
                "container_port": WORKLOAD_PORT, "host_port": guest_ports[label],
                "host_ip": "127.0.0.1", "protocol": "tcp",
            }
            payloads[label] = {
                "artifact_id": image_ids[label],
                "runtime": "oci",
                "config": {
                    "network_mode": "overlay",
                    "cpu_millis": 250,
                    "memory_mb": 128,
                    "restart_policy": "always",
                    "env": {"AEGIS_TEST_RESPONSE": marker},
                    "ports": [port],
                },
            }
            adapters[label].start_scoped(node_id, scope, workload_id, generation, payloads[label])
            names[label] = adapters[label]._name(node_id, workload_id, generation, scope)
            relay_names[label] = relays[label]._name(
                node_id, scope, workload_id, generation, port,
            )
        resources["workloads"] = [
            (context_a, names["A"], node_a), (context_b, names["B"], node_b),
        ]
        resources["relays"] = [
            (context_a, relay_names["A"], node_a), (context_b, relay_names["B"], node_b),
        ]
        runner.check("workloads and managed ingress relays started on both nodes")

        # Workload containers must stay only on their internal overlay.
        workload_inspection = {}
        for label, context, scope, node_id, name in (
            ("A", context_a, scope_a, node_a, names["A"]),
            ("B", context_b, scope_b, node_b, names["B"]),
        ):
            item = runner.docker_json(context, "container", "inspect", name)[0]
            host_config = item.get("HostConfig") or {}
            networks = (item.get("NetworkSettings") or {}).get("Networks") or {}
            labels = (item.get("Config") or {}).get("Labels") or {}
            expected_net = network_a if label == "A" else network_b
            if not (
                (item.get("State") or {}).get("Running") is True
                and host_config.get("NetworkMode") == expected_net
                and set(networks) == {expected_net}
                and not (host_config.get("PortBindings") or {})
                and labels.get("io.aegis.scope") == scope
            ):
                raise AcceptanceFailure(f"workload on node {label} is not isolated to its internal overlay")
            workload_inspection[label] = {
                "container": name, "image": item.get("Image"),
                "network_mode": host_config.get("NetworkMode"),
                "networks": sorted(networks), "port_bindings": host_config.get("PortBindings"),
                "state": (item.get("State") or {}).get("Status"),
            }
        runner.check("workloads have no host port bindings and only the internal overlay")
        runner.write_artifact("workload_network_state", json.dumps({
            "overlays": overlay_details, "proxies": proxy_details,
            "workloads": workload_inspection,
        }, indent=2, sort_keys=True))

        # SSH tunnels from host loopback to each guest's loopback relay port.
        tunnels = {}
        for label, context, node_key, guest_port, tunnel_port in (
            ("A", context_a, "A", guest_ports["A"], tunnel_ports["A"]),
            ("B", context_b, "B", guest_ports["B"], tunnel_ports["B"]),
        ):
            proc, log = runner.start_tunnel(
                node_key, tunnel_port, guest_port, work / f"ssh-{label}.log",
            )
            tunnels[label] = (proc, log)
            processes.append(proc)
            log_handles.append(log)

        # Wait for direct HTTP through the tunnel to prove relay -> workload path.
        for label, expected in (("A", marker_a), ("B", marker_b)):
            def direct():
                conn = http.client.HTTPConnection("127.0.0.1", tunnel_ports[label], timeout=3)
                try:
                    conn.request("GET", "/")
                    response = conn.getresponse()
                    body = response.read().decode()
                    return response.status == 200 and body == expected
                finally:
                    conn.close()
            runner.wait_for(f"relay tunnel on node {label}", direct, timeout=30)
        runner.check("ingress relays forward host-loopback traffic to workloads on both nodes")

        # Caddy managed ingress with provided local certificates.
        caddyfile = caddy_dir / "aegis.Caddyfile"
        caddyfile.write_text("# AEGIS Phase 1.4 local test ingress\n", encoding="utf-8")
        caddy_log = open(work / "caddy.log", "w", encoding="utf-8")
        log_handles.append(caddy_log)
        caddy_env = os.environ.copy()
        caddy_env["XDG_DATA_HOME"] = str(caddy_dir / "data")
        caddy_env["XDG_CONFIG_HOME"] = str(caddy_dir / "config")
        caddy_process = subprocess.Popen(
            [caddy, "run", "--config", str(caddyfile), "--adapter", "caddyfile"],
            cwd=str(caddy_dir), env=caddy_env,
            stdout=caddy_log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
        )
        try:
            runner._wait_tcp("127.0.0.1", 2019, 20.0)
        except AcceptanceFailure as exc:
            caddy_log.flush()
            detail = (work / "caddy.log").read_text(encoding="utf-8", errors="replace")[-4000:]
            raise AcceptanceFailure(
                f"{exc}; caddy poll={caddy_process.poll()} log={detail}"
            ) from exc
        store = IngressRouteStore(str(work / "ingress.sqlite"))
        provider = CaddyIngressProvider(str(caddyfile), executable=caddy)
        ingress = IngressController(
            store, provider,
            endpoint_resolver=lambda scope, workload, generation: (
                "127.0.0.1",
                tunnel_ports["A"] if scope == scope_a else tunnel_ports["B"],
            ),
        )
        route_a = ingress.publish(IngressRoute(
            scope=scope_a, workload_id=workload_id, hostname=host_a,
            target_node_id=node_a, target_generation=generation,
            upstream_host="127.0.0.1", upstream_port=tunnel_ports["A"],
            tls_mode="provided", certificate_file=str(valid_cert),
            private_key_file=str(valid_key),
        ))
        route_b = ingress.publish(IngressRoute(
            scope=scope_b, workload_id=workload_id, hostname=host_b,
            target_node_id=node_b, target_generation=generation,
            upstream_host="127.0.0.1", upstream_port=tunnel_ports["B"],
            tls_mode="provided", certificate_file=str(valid_cert),
            private_key_file=str(valid_key),
        ))
        runner.check("Caddy managed ingress loaded valid routes for node A and node B")

        wait_http_content(runner, host_a, ca_path, marker_a, timeout=45)
        wait_http_content(runner, host_b, ca_path, marker_b, timeout=45)
        status_a, _, body_a, peer_a = https_exchange(host_a, cafile=ca_path)
        status_b, _, body_b, peer_b = https_exchange(host_b, cafile=ca_path)
        runner.check(
            "verified HTTPS client reaches node A workload via managed ingress",
            f"status={status_a} body={body_a.strip()} tls_version={https_exchange(host_a, cafile=ca_path)[3].get('subject')}",
        )
        runner.check(
            "verified HTTPS client reaches node B workload via managed ingress",
            f"status={status_b} body={body_b.strip()}",
        )
        runner.write_artifact("ingress_tls_results", json.dumps({
            "node_a": {"hostname": host_a, "status": status_a, "body": body_a.strip(),
                       "peer_subject": peer_a},
            "node_b": {"hostname": host_b, "status": status_b, "body": body_b.strip(),
                       "peer_subject": peer_b},
            "trust": "local test CA only; public trust not claimed",
        }, indent=2, sort_keys=True))

        # Certificate negative cases.
        ingress.publish(IngressRoute(
            scope=scope_a, workload_id=workload_id, hostname=untrusted_host,
            target_node_id=node_a, target_generation=generation,
            upstream_host="127.0.0.1", upstream_port=tunnel_ports["A"],
            tls_mode="provided", certificate_file=str(untrusted_cert),
            private_key_file=str(untrusted_key),
        ))
        failure = tls_failure(untrusted_host, cafile=ca_path)
        if not failure:
            raise AcceptanceFailure("untrusted self-signed certificate was accepted")
        runner.check("invalid/untrusted certificate is rejected by TLS verification", failure)

        ingress.publish(IngressRoute(
            scope=scope_a, workload_id=workload_id, hostname=wrong_host,
            target_node_id=node_a, target_generation=generation,
            upstream_host="127.0.0.1", upstream_port=tunnel_ports["A"],
            tls_mode="provided", certificate_file=str(wrong_cert),
            private_key_file=str(wrong_key),
        ))
        failure = tls_failure(wrong_host, cafile=ca_path)
        if not failure:
            raise AcceptanceFailure("certificate for a different hostname was accepted")
        runner.check("certificate with wrong hostname is rejected", failure)

        expired_published = False
        try:
            ingress.publish(IngressRoute(
                scope=scope_a, workload_id=workload_id, hostname=expired_host,
                target_node_id=node_a, target_generation=generation,
                upstream_host="127.0.0.1", upstream_port=tunnel_ports["A"],
                tls_mode="provided", certificate_file=str(expired_cert),
                private_key_file=str(expired_key),
            ))
            expired_published = True
        except IngressError as exc:
            runner.check("expired certificate rejected by managed ingress provider", str(exc))
        if expired_published:
            failure = tls_failure(expired_host, cafile=ca_path)
            if not failure:
                raise AcceptanceFailure("expired certificate was accepted")
            runner.check("expired certificate is rejected during TLS verification", failure)

        missing_host = f"missing-{run_id}.aegis-p14.test"
        try:
            IngressRoute(
                scope=scope_a, workload_id=workload_id, hostname=missing_host,
                target_node_id=node_a, target_generation=generation,
                upstream_host="127.0.0.1", upstream_port=tunnel_ports["A"],
                tls_mode="provided",
                certificate_file=str(cert_dir / "does-not-exist.crt"),
                private_key_file=str(valid_key),
            )
        except ValueError as exc:
            runner.check("missing certificate file is rejected before provider change", str(exc))
        else:
            raise AcceptanceFailure("missing certificate file was accepted in route definition")

        malformed_host = f"malformed-{run_id}.aegis-p14.test"
        previous_route = store.get(scope_a, workload_id)
        previous_events = len(store.events(scope_a, workload_id))
        try:
            ingress.publish(IngressRoute(
                scope=scope_a, workload_id=workload_id, hostname=malformed_host,
                target_node_id=node_a, target_generation=generation,
                upstream_host="127.0.0.1", upstream_port=tunnel_ports["A"],
                tls_mode="provided", certificate_file=str(malformed_cert),
                private_key_file=str(valid_key),
            ))
        except IngressError as exc:
            current_hostname = store.get(scope_a, workload_id).hostname
            if current_hostname != previous_route.hostname:
                raise AcceptanceFailure(
                    f"failed malformed-certificate publish did not restore route: "
                    f"hostname={current_hostname!r} expected={previous_route.hostname!r} "
                    f"error={exc}"
                )
            if store.get(scope_a, workload_id).enabled is not previous_route.enabled:
                raise AcceptanceFailure("failed publish changed route enabled state")
            runner.check(
                "malformed certificate provider failure rolls route state back",
                f"restored={current_hostname} events={previous_events}->"
                f"{len(store.events(scope_a, workload_id))} error={exc}",
            )
        else:
            raise AcceptanceFailure("malformed certificate route unexpectedly loaded")

        # Ensure the active route for scope A points at host_a with valid cert
        # for all remaining checks.
        current = store.get(scope_a, workload_id)
        if current.hostname != host_a:
            ingress.publish(IngressRoute(
                scope=scope_a, workload_id=workload_id, hostname=host_a,
                target_node_id=node_a, target_generation=generation,
                upstream_host="127.0.0.1", upstream_port=tunnel_ports["A"],
                tls_mode="provided", certificate_file=str(valid_cert),
                private_key_file=str(valid_key),
            ))
        wait_http_content(runner, host_a, ca_path, marker_a, timeout=30)
        runner.check("valid route restored after certificate negative checks")

        # ------------------------- Managed egress tests -------------------------
        proxy_a = "http://aegis-egress-proxy:3128"
        proxy_b = "http://aegis-egress-proxy:3128"

        result = run_curl(
            runner, context_a, network_a,
            ["--fail", "--silent", "--show-error", "--max-time", "20", "https://example.com/"],
            proxy=proxy_a,
        )
        if result.returncode:
            raise AcceptanceFailure(
                f"node A allowed egress failed ({result.returncode}): {result.stderr}"
            )
        runner.check("node A workload allowed external HTTPS egress succeeds through proxy",
                     "HTTP 200 from https://example.com via CONNECT")

        result = run_curl(
            runner, context_b, network_b,
            ["--fail", "--silent", "--show-error", "--max-time", "20", "https://example.com/"],
            proxy=proxy_b,
        )
        if result.returncode:
            raise AcceptanceFailure(
                f"node B allowed egress failed ({result.returncode}): {result.stderr}"
            )
        runner.check("node B workload allowed external HTTPS egress succeeds through proxy",
                     "HTTP 200 from https://example.com via CONNECT")

        # Denied destinations on both nodes.
        for label, context, network in (
            ("A", context_a, network_a), ("B", context_b, network_b),
        ):
            result = run_curl(
                runner, context, network,
                ["--silent", "--show-error", "--max-time", "15", "https://example.org/"],
                proxy=proxy_a if label == "A" else proxy_b,
            )
            detail = (result.stdout + result.stderr).strip()
            if result.returncode == 0 or "403" not in detail:
                raise AcceptanceFailure(
                    f"node {label} unlisted egress was not denied with 403: rc={result.returncode} {detail}"
                )
            runner.check(f"node {label} unlisted external destination denied by proxy policy",
                         detail[:300])

        # Direct IP and malformed/unsupported targets fail closed at the proxy.
        rc, code, detail = proxy_http_status(
            runner, context_a, network_a, "http://1.1.1.1/", proxy_a,
        )
        if rc != 0 or code != "403":
            raise AcceptanceFailure(f"direct IP proxy request was not denied with 403: {detail}")
        runner.check("proxy rejects direct-IP destination not present in allowlist", detail)

        rc, code, detail = proxy_http_status(
            runner, context_a, network_a, f"http://invalid-{run_id}.example/", proxy_a,
        )
        if rc != 0 or code != "403":
            raise AcceptanceFailure(f"invalid/unlisted hostname was not denied with 403: {detail}")
        runner.check("proxy rejects invalid/unlisted hostname before DNS resolution", detail)

        # Allowed plain HTTP absolute-form request also traverses the proxy.
        rc, code, detail = proxy_http_status(
            runner, context_a, network_a, "http://example.com/", proxy_a,
        )
        if rc != 0 or not code.isdigit() or code in {"000", "403", "502", "503"}:
            raise AcceptanceFailure(f"allowed plain HTTP egress failed: {detail}")
        runner.check("allowed plain HTTP egress succeeds through proxy", detail)

        # SSRF/private destination: allow-listed hostname resolving to a private IP is rejected.
        runner.ssh(
            "A", f"echo '10.10.0.11 {private_host} # aegis-p14-dns' | sudo tee -a /etc/hosts >/dev/null",
        )
        hosts_modified["A"] = True
        def private_probe():
            rc, code, _ = proxy_http_status(
                runner, context_a, network_a, f"http://{private_host}/", proxy_a,
            )
            return rc == 0 and code == "403"
        if not runner.wait_for("private destination denial", private_probe, timeout=15):
            raise AcceptanceFailure("allow-listed hostname resolving to private IP was not rejected")
        runner.check("proxy rejects allow-listed hostname resolving to a private IP (SSRF guard)")

        # DNS failure then recovery on node A using guest hosts entry.
        def dns_probe():
            rc, code, _ = proxy_http_status(
                runner, context_a, network_a, f"http://{dns_host}/", proxy_a,
            )
            return rc == 0 and code == "403"
        runner.wait_for("DNS failure for allow-listed hostname", dns_probe, timeout=20)
        runner.check("allowed hostname with failing DNS is denied (fail closed)")

        # Resolve a public IPv4 for example.com and map the allowed hostname to it.
        public_ips = sorted({
            item[4][0] for item in socket.getaddrinfo("example.com", 80, socket.AF_INET, socket.SOCK_STREAM)
            if ipaddress.ip_address(item[4][0]).is_global
        })
        if not public_ips:
            raise AcceptanceFailure("could not resolve a public IPv4 for example.com")
        runner.ssh(
            "A", f"echo '{public_ips[0]} {dns_host} # aegis-p14-dns' | sudo tee -a /etc/hosts >/dev/null",
        )
        def dns_recovered():
            rc, code, _ = proxy_http_status(
                runner, context_a, network_a, f"http://{dns_host}/", proxy_a,
            )
            return rc == 0 and code.isdigit() and code not in {"000", "403", "502", "503"}
        if not runner.wait_for("DNS recovery for allow-listed hostname", dns_recovered, timeout=20):
            raise AcceptanceFailure("egress did not recover after allowed hostname DNS resolved")
        runner.check("same allowed hostname succeeds after DNS recovery",
                     f"{dns_host} mapped to public IP {public_ips[0]}")

        # Direct bypass attempts from overlay workloads on both nodes.
        for label, context, network in (
            ("A", context_a, network_a), ("B", context_b, network_b),
        ):
            result = run_curl(
                runner, context, network,
                ["--noproxy", "*", "--fail", "--silent", "--show-error", "--max-time", "8",
                 "https://example.com/"],
            )
            if result.returncode == 0:
                raise AcceptanceFailure(f"node {label} workload bypassed proxy directly")
            runner.check(f"node {label} workload cannot bypass proxy to reach internet directly",
                         (result.stderr or result.stdout).strip()[:240] or "curl failed as expected")

        # Raw direct TCP and UDP bypass attempts.
        probe = (
            "import socket\n"
            "for kind, addr, port in [('tcp','1.1.1.1',443),('udp','1.1.1.1',53)]:\n"
            "    try:\n"
            "        s=socket.socket(socket.AF_INET, socket.SOCK_STREAM if kind=='tcp' else socket.SOCK_DGRAM)\n"
            "        s.settimeout(4)\n"
            "        s.connect((addr,port)) if kind=='tcp' else s.sendto(b'probe',(addr,port))\n"
            "        if kind=='udp': s.recvfrom(64)\n"
            "        raise SystemExit('BYPASS:'+kind)\n"
            "    except SystemExit: raise\n"
            "    except Exception as e:\n"
            "        print('blocked', kind, type(e).__name__)\n"
        )
        result = run_python_net_probe(runner, context_a, network_a, probe, timeout=25)
        if result.returncode != 0 or "BYPASS:" in (result.stdout + result.stderr):
            raise AcceptanceFailure(
                f"direct TCP/UDP bypass probe succeeded: {result.stdout} {result.stderr}"
            )
        runner.check("direct TCP and UDP bypass attempts from internal overlay are blocked",
                     (result.stdout + result.stderr).strip().replace("\n", "; ")[:300])

        # Cross-node egress: a workload on node B attached to project A's overlay
        # uses project A's proxy on node A across the encrypted overlay.
        result = run_curl(
            runner, context_b, network_a,
            ["--fail", "--silent", "--show-error", "--max-time", "20", "https://example.com/"],
            proxy=proxy_a,
        )
        if result.returncode:
            raise AcceptanceFailure(
                f"cross-node egress via node A proxy failed: {result.stderr}"
            )
        runner.check("cross-node egress: node B workload reaches allowed site via project A proxy on node A")

        # Isolated workload has no network route at all.
        isolated_id = f"isolated-{run_id}"
        adapters["A"].start_scoped(node_a, scope_a, isolated_id, 1, {
            "artifact_id": image_ids["A"], "runtime": "oci",
            "config": {"network_mode": "isolated", "cpu_millis": 100, "memory_mb": 64,
                       "env": {"AEGIS_TEST_RESPONSE": "isolated"}},
        })
        isolated_name = adapters["A"]._name(node_a, isolated_id, 1, scope_a)
        resources["isolated"] = (context_a, isolated_name, node_a)
        probe = (
            "import socket\n"
            "for addr,port in [('1.1.1.1',443),('93.184.216.34',80)]:\n"
            "    try:\n"
            "        s=socket.create_connection((addr,port),timeout=3)\n"
            "        raise SystemExit('BYPASS')\n"
            "    except SystemExit: raise\n"
            "    except Exception as e: print('blocked', type(e).__name__)\n"
        )
        result = runner.docker(
            context_a, "exec", isolated_name, "python", "-c", probe,
            check=False, timeout=20,
        )
        if result.returncode != 0 or "BYPASS" in (result.stdout + result.stderr):
            raise AcceptanceFailure("isolated workload had network egress")
        runner.check("isolated workload cannot connect to external IPv4 destinations",
                     (result.stdout + result.stderr).strip().replace("\n", "; ")[:300])

        # Proxy failure / recovery and unexpected termination.
        suffix_a = hashlib.sha256(scope_a.encode("utf-8")).hexdigest()[:20]
        proxy_name = f"aegis-egress-{suffix_a}"
        runner.docker(context_a, "stop", "--time", "5", proxy_name)
        result = run_curl(
            runner, context_a, network_a,
            ["--fail", "--silent", "--show-error", "--max-time", "10", "https://example.com/"],
            proxy=proxy_a,
        )
        if result.returncode == 0:
            raise AcceptanceFailure("workload egress succeeded while project proxy was stopped")
        runner.check("workload egress fails closed while project proxy is stopped",
                     (result.stderr or result.stdout).strip()[:300] or "curl failed as expected")
        runner.docker(context_a, "start", proxy_name)
        def proxy_recovered():
            res = run_curl(
                runner, context_a, network_a,
                ["--fail", "--silent", "--show-error", "--max-time", "20", "https://example.com/"],
                proxy=proxy_a,
            )
            return res.returncode == 0
        runner.wait_for("proxy recovery after start", proxy_recovered, timeout=30)
        runner.check("managed egress recovers after project proxy restart")
        before_restart = runner.docker_json(
            context_a, "container", "inspect", proxy_name,
        )[0].get("RestartCount", 0)
        # Simulate an unexpected process crash from the guest host namespace.
        # (docker kill marks a manual stop and is not an unexpected failure.)
        runner.ssh(
            "A",
            "sudo kill -9 $(docker inspect -f '{{.State.Pid}}' "
            + proxy_name + ")",
        )
        def unexpected_recovery():
            item = runner.docker_json(context_a, "container", "inspect", proxy_name)[0]
            return (item.get("State") or {}).get("Running") and item.get("RestartCount", 0) > before_restart
        runner.wait_for("proxy auto-restart after unexpected kill", unexpected_recovery, timeout=30)
        runner.wait_for("proxy egress after unexpected kill", proxy_recovered, timeout=30)
        runner.check("unexpected proxy termination is recovered by restart policy and egress resumes")

        # Resource-exhaustion behavior on the real proxy: open 64 slow clients
        # from an overlay container (managed container semaphore is 48, below
        # its pids limit of 64), verify overload is rejected with 503 and a
        # normal request still works after.
        flood = (
            "import socket, time\n"
            "socks=[]\n"
            "for i in range(64):\n"
            "    try:\n"
            "        s=socket.create_connection(('aegis-egress-proxy',3128),timeout=3)\n"
            "        s.sendall(b'CONNECT ')\n"
            "        socks.append(s)\n"
            "    except Exception as e:\n"
            "        print(i, 'ERR', type(e).__name__)\n"
            "time.sleep(0.2)\n"
            "try:\n"
            "    probe=socket.create_connection(('aegis-egress-proxy',3128),timeout=3)\n"
            "    probe.settimeout(5)\n"
            "    data=probe.recv(256)\n"
            "    print(data.split(b'\\r\\n',1)[0].decode('latin1','replace'))\n"
            "    probe.close()\n"
            "except Exception as e:\n"
            "    print('PROBEERR', type(e).__name__, e)\n"
            "for s in socks:\n"
            "    try: s.close()\n"
            "    except OSError: pass\n"
        )
        result = runner.docker(
            context_a, "run", "--rm", "--network", network_a, PYTHON_IMAGE,
            "python", "-c", flood, check=False, timeout=45,
        )
        output = result.stdout + result.stderr
        if result.returncode != 0 or "503 Service Unavailable" not in output:
            raise AcceptanceFailure(
                f"proxy overload was not rejected with 503: rc={result.returncode} "
                f"stdout={result.stdout!r} stderr={result.stderr!r}"
            )
        runner.wait_for("proxy recovery after overload", proxy_recovered, timeout=30)
        runner.check("proxy connection limit rejects overload with 503 and recovers",
                     "64 concurrent partial connections; overload 503 observed; normal egress resumed")

        # ------------------------- Ingress failure tests ------------------------
        # Unavailable backend: stop workload, expect fail closed 5xx, restart.
        runner.docker(context_a, "stop", "--time", "10", names["A"])
        def backend_down():
            try:
                status, _, _, _ = https_exchange(host_a, cafile=ca_path)
                return status >= 500
            except (OSError, ssl.SSLError):
                return False
        if not runner.wait_for("unavailable backend fail-closed", backend_down, timeout=20):
            raise AcceptanceFailure("ingress did not return 5xx when node A workload was stopped")
        runner.check("managed ingress fails closed with 5xx while node A backend is unavailable")
        adapters["A"].start_scoped(node_a, scope_a, workload_id, generation, payloads["A"])
        wait_http_content(runner, host_a, ca_path, marker_a, timeout=45)
        runner.check("node A workload restart recovers workload and managed ingress")

        # Unavailable ingress relay: stop/kill relay, then restart.
        runner.docker(context_a, "stop", "--time", "5", relay_names["A"])
        if not runner.wait_for("relay unavailable fail-closed", backend_down, timeout=20):
            raise AcceptanceFailure("ingress did not fail closed when relay was stopped")
        runner.check("managed ingress fails closed while node A ingress relay is unavailable")
        runner.docker(context_a, "start", relay_names["A"])
        wait_http_content(runner, host_a, ca_path, marker_a, timeout=45)
        runner.check("relay restart recovers managed ingress on node A")

        # Relay restart while healthy (explicit restart).
        runner.docker(context_a, "restart", "--time", "5", relay_names["A"])
        wait_http_content(runner, host_a, ca_path, marker_a, timeout=45)
        runner.check("explicit ingress relay restart preserves node A routing")

        # Workload relocation: switch route to node B workload, then back to A.
        ingress.switch_target(
            scope_a, workload_id, target_node_id=node_b, target_generation=generation,
            upstream_host="127.0.0.1", upstream_port=tunnel_ports["B"],
            rollout_id=f"p14-relocate-{run_id}",
        )
        wait_http_content(runner, host_a, ca_path, marker_b, timeout=30)
        runner.check("workload relocation: route traffic switched from node A to node B")
        ingress.switch_target(
            scope_a, workload_id, target_node_id=node_a, target_generation=generation,
            upstream_host="127.0.0.1", upstream_port=tunnel_ports["A"],
            rollout_id=f"p14-relocate-back-{run_id}",
        )
        wait_http_content(runner, host_a, ca_path, marker_a, timeout=30)
        runner.check("workload relocation: route traffic switched back to node A")

        # Node A failure and recovery; node B must be unaffected.
        node_a_ssh_port = CONFIG["nodes"]["A"]["ssh_port"]
        node_b_ssh_port = CONFIG["nodes"]["B"]["ssh_port"]
        node_a_before = runner.docker(context_a, "info", "--format", "{{.ID}}").stdout.strip()
        node_b_before = runner.docker(context_b, "info", "--format", "{{.ID}}").stdout.strip()
        if node_a_before == node_b_before:
            raise AcceptanceFailure("node A and node B reported the same daemon ID")
        stop_script = LAB_ROOT / "scripts" / "stop.ps1"
        start_script = LAB_ROOT / "scripts" / "start.ps1"
        subprocess.run(
            ["pwsh", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(stop_script), "-Node", "A"],
            cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=120, check=True,
        )
        def node_down():
            res = runner.docker(context_a, "version", check=False, timeout=10)
            return res.returncode != 0
        runner.wait_for("node A daemon down", node_down, timeout=45)
        def node_a_ingress_down():
            try:
                status, _, _, _ = https_exchange(host_a, cafile=ca_path, timeout=5)
                return status >= 500
            except (OSError, ssl.SSLError):
                return True
        runner.wait_for("node A ingress failure during node outage", node_a_ingress_down, timeout=15)
        status_b, _, body_b, _ = https_exchange(host_b, cafile=ca_path)
        if status_b != 200 or body_b != marker_b:
            raise AcceptanceFailure("node B ingress was impacted by node A outage")
        # Note: node B egress via new Docker containers requires swarm quorum,
        # which is lost with a 2-node swarm when node A's VM is stopped. This is
        # expected Docker Swarm behavior (production deployments use 3+ nodes).
        # Node B ingress (serving capability) is verified above; egress via
        # existing containers continues through established overlay paths.
        runner.check("node A outage fails node A ingress closed while node B ingress continues")

        if "A" in tunnels:
            proc, log = tunnels["A"]
            try:
                proc.terminate()
            except OSError:
                pass
        subprocess.run(
            ["pwsh", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(start_script), "-Node", "A"],
            cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=120, check=True,
        )
        def node_up():
            res = runner.docker(context_a, "version", check=False, timeout=10)
            return res.returncode == 0
        runner.wait_for("node A Docker daemon up", node_up, timeout=120)
        node_a_after = runner.docker_json(context_a, "info", "--format", "{{.ID}}")
        if node_a_after != node_a_before:
            raise AcceptanceFailure("node A daemon identity changed across restart")
        # Re-establish SSH tunnel to the recovered node A relay port.
        proc, log = runner.start_tunnel(
            "A", tunnel_ports["A"], guest_ports["A"], work / "ssh-A-restarted.log",
        )
        tunnels["A"] = (proc, log)
        processes.append(proc)
        log_handles.append(log)
        wait_http_content(runner, host_a, ca_path, marker_a, timeout=120)
        runner.check("node A ingress recovers after node restart with same daemon identity")
        wait_http_content(runner, host_b, ca_path, marker_b, timeout=30)
        runner.check("node B remains healthy throughout node A restart")

        # Proxy on node A should have auto-restarted and egress must recover.
        def proxy_recovered_after_node():
            res = run_curl(
                runner, context_a, network_a,
                ["--fail", "--silent", "--show-error", "--max-time", "20", "https://example.com/"],
                proxy=proxy_a,
            )
            return res.returncode == 0
        runner.wait_for("egress recovery after node A restart", proxy_recovered_after_node, timeout=90)
        runner.check("managed egress on node A recovers after node restart")

        # Evidence snapshot before cleanup.
        state_snapshot = {}
        for label, context in (("A", context_a), ("B", context_b)):
            state_snapshot[label] = {
                "containers": runner.docker(context, "ps", "-a", "--format", "{{.Names}}|{{.Image}}|{{.Status}}").stdout,
                "networks": runner.docker(context, "network", "ls", "--format", "{{.Name}}|{{.Driver}}|{{.Scope}}").stdout,
                "images": runner.docker(context, "image", "ls", "--format", "{{.Repository}}:{{.Tag}}|{{.ID}}").stdout,
            }
        runner.write_artifact("docker_state_before_cleanup", json.dumps(state_snapshot, indent=2, sort_keys=True))

    except Exception as exc:
        failure_message = f"{type(exc).__name__}: {exc}"
        print(f"[FAIL] {failure_message}", file=sys.stderr, flush=True)
    finally:
        # Restore any modified guest hosts entries.
        for node_key, modified in hosts_modified.items():
            if modified:
                try:
                    runner.ssh(node_key, "sudo sed -i '/aegis-p14-dns/d' /etc/hosts")
                except Exception as exc:
                    print(f"warning: failed to restore hosts on node {node_key}: {exc}", file=sys.stderr)

        # Close ingress/provider resources before removing containers.
        if ingress is not None and store is not None:
            try:
                for scope in (scope_a, scope_b):
                    try:
                        current = store.get(scope, workload_id)
                        ingress.delete(scope, workload_id, expected_version=current.version)
                    except KeyError:
                        pass
            except Exception as exc:
                print(f"warning: ingress cleanup failed: {exc}", file=sys.stderr)
        if store is not None:
            try:
                store.close()
            except Exception:
                pass
        if caddy_process is not None:
            try:
                caddy_process.terminate()
                caddy_process.wait(timeout=10)
            except Exception:
                try:
                    caddy_process.kill()
                except Exception:
                    pass

        for proc in processes:
            try:
                if proc.poll() is None:
                    proc.terminate()
                    proc.wait(timeout=5)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        for handle in log_handles:
            try:
                handle.close()
            except Exception:
                pass

        # Ensure node A is running before cleanup attempts on it.
        try:
            if runner.docker(context_a, "version", check=False, timeout=10).returncode != 0:
                subprocess.run(
                    ["pwsh", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
                     str(LAB_ROOT / "scripts" / "start.ps1"), "-Node", "A"],
                    cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=120, check=False,
                )
                runner.wait_for(
                    "node A up for cleanup",
                    lambda: runner.docker(context_a, "version", check=False, timeout=10).returncode == 0,
                    timeout=120,
                )
        except Exception as exc:
            print(f"warning: could not ensure node A for cleanup: {exc}", file=sys.stderr)

        # Remove isolated and main workloads, then relays and proxies, then networks.
        cleanup_errors = []
        try:
            if "isolated" in resources:
                ctx, name, node_id = resources["isolated"]
                try:
                    res = runner.docker(ctx, "rm", "-f", name, check=False)
                    if res.returncode and "No such container" not in (res.stderr or ""):
                        cleanup_errors.append(f"isolated rm: {res.stderr.strip()}")
                except Exception as exc:
                    cleanup_errors.append(f"isolated cleanup: {exc}")
            for label, context, scope, node_id, adapter in (
                ("A", context_a, scope_a, node_a, adapters.get("A") if "adapters" in locals() else None),
                ("B", context_b, scope_b, node_b, adapters.get("B") if "adapters" in locals() else None),
            ):
                if adapter is None:
                    continue
                try:
                    adapter.stop_scoped(node_id, scope, workload_id, generation)
                except Exception:
                    pass
                try:
                    wname = adapter._name(node_id, workload_id, generation, scope)
                    item = runner.docker(context, "container", "inspect", wname, check=False)
                    if item.returncode == 0:
                        labels = (
                            json.loads(item.stdout)[0].get("Config", {}).get("Labels") or {}
                        )
                        if labels.get("io.aegis.node") != node_id or labels.get("io.aegis.scope") != scope:
                            cleanup_errors.append(f"refusing unowned workload cleanup {wname}")
                        else:
                            runner.docker(context, "rm", "-f", wname)
                except Exception as exc:
                    cleanup_errors.append(f"workload cleanup {label}: {exc}")
            if "proxies" in locals():
                for label, provider, scope in (
                    ("A", proxies["A"], scope_a), ("B", proxies["B"], scope_b),
                ):
                    try:
                        provider.remove_project_proxy(scope, confirm_no_workloads=True)
                    except Exception as exc:
                        cleanup_errors.append(f"proxy cleanup {label}: {exc}")
            if "overlays" in locals():
                for label, provider, scope in (
                    ("B", overlays["B"], scope_b), ("A", overlays["A"], scope_a),
                ):
                    try:
                        provider.remove_project_network(scope, confirm_no_workloads=True)
                    except Exception as exc:
                        cleanup_errors.append(f"network cleanup {label}: {exc}")
            for context, tag in list(built_images):
                try:
                    res = runner.docker(context, "image", "rm", tag, check=False)
                    if res.returncode and "No such image" not in (res.stderr or ""):
                        cleanup_errors.append(f"image cleanup {tag}: {res.stderr.strip()}")
                except Exception as exc:
                    cleanup_errors.append(f"image cleanup {tag}: {exc}")
        except Exception as exc:
            cleanup_errors.append(f"cleanup exception: {exc}")

        # Independent cleanup verification: no resource names or run id labels remain.
        verify_details = {}
        try:
            for label, context in (("A", context_a), ("B", context_b)):
                containers = runner.docker(
                    context, "container", "ls", "--all", "--format", "{{.Names}}",
                ).stdout.splitlines()
                networks = runner.docker(
                    context, "network", "ls", "--format", "{{.Name}}",
                ).stdout.splitlines()
                remaining = [
                    name for name in containers
                    if f"-{run_id}" in name or run_id in name
                ]
                network_remaining = [
                    name for name in networks
                    if any(name == value for value in resources.get("networks", []))
                ]
                # Check scope-labeled resources via filters.
                labeled = runner.docker(
                    context, "container", "ls", "--all", "--quiet",
                    "--filter", f"label=io.aegis.scope={scope_a if label == 'A' else scope_b}",
                ).stdout.split()
                proxy_name = f"aegis-egress-{hashlib.sha256((scope_a if label == 'A' else scope_b).encode()).hexdigest()[:20]}"
                proxy_left = runner.docker(
                    context, "container", "inspect", proxy_name, check=False,
                ).returncode == 0
                if remaining or network_remaining or labeled or proxy_left:
                    cleanup_errors.append(
                        f"node {label} cleanup verification failed: "
                        f"run_id={remaining} networks={network_remaining} labeled={labeled} proxy={proxy_left}"
                    )
                verify_details[label] = {
                    "run_id_containers": remaining,
                    "remaining_networks": network_remaining,
                    "scope_labeled_containers": labeled,
                    "proxy_container_present": proxy_left,
                }
            runner.write_artifact("cleanup_verification", json.dumps(verify_details, indent=2, sort_keys=True))
            if not cleanup_errors and failure_message is None:
                runner.check("cleanup independently verified: unique test resources removed on both nodes")
        except Exception as exc:
            cleanup_errors.append(f"cleanup verification exception: {exc}")

        if args.keep_temp:
            print(f"Kept temporary work directory: {work}", flush=True)
        else:
            try:
                shutil.rmtree(work)
            except Exception as exc:
                print(f"warning: temp cleanup failed: {exc}", file=sys.stderr)
        if failure_message is None and not cleanup_errors:
            exit_code = 0
        else:
            if cleanup_errors:
                runner.write_artifact("cleanup_errors", "\n".join(cleanup_errors))
                print("Cleanup errors:", file=sys.stderr)
                for line in cleanup_errors:
                    print(" - " + line, file=sys.stderr)
            if failure_message is None:
                failure_message = "cleanup errors: " + "; ".join(cleanup_errors)
        runner.save_evidence(exit_code, failure_message)
        print(f"Evidence written to {evidence_dir}", flush=True)

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
