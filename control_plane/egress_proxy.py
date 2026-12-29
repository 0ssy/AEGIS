"""Default-deny HTTP CONNECT egress proxy for isolated AEGIS project overlays.

Workloads have no direct external route: their Docker overlay remains internal.
A per-project proxy is attached to that overlay and to the host's outbound
bridge. Only explicitly allowed DNS names and TCP ports are tunneled.
"""
from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import json
import os
import re
import select
import socket
import socketserver
import threading
from typing import Optional


def _getaddrinfo_with_timeout(host: str, port: int, *, timeout: float = 5.0):
    """Resolve host:port with a finite timeout.

    socket.getaddrinfo accepts no timeout parameter; on some platforms it can
    block indefinitely if the DNS server is unreachable. Run it in a worker
    thread and join with a deadline so DNS resolution can never hang the
    proxy.
    """
    result: list = []
    error: list[BaseException | None] = [None]

    def _resolve() -> None:
        try:
            result.extend(socket.getaddrinfo(host, port, type=socket.SOCK_STREAM))
        except OSError as exc:  # captured and re-raised in the caller
            error[0] = exc

    worker = threading.Thread(target=_resolve, daemon=True)
    worker.start()
    worker.join(timeout)
    if worker.is_alive():
        raise EgressPolicyError(f"DNS resolution timed out for {host}:{port}")
    if error[0] is not None:
        raise error[0]
    return result


class EgressPolicyError(RuntimeError):
    """An egress request is malformed, disallowed, or unsafe."""


_DOMAIN = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)


@dataclass(frozen=True)
class EgressRule:
    host_pattern: str
    ports: tuple[int, ...]

    def __post_init__(self):
        if not isinstance(self.host_pattern, str):
            raise ValueError("egress host_pattern must be a string")
        pattern = self.host_pattern.lower().rstrip(".")
        suffix = pattern[2:] if pattern.startswith("*.") else pattern
        if not _DOMAIN.fullmatch(suffix):
            raise ValueError("egress host_pattern must be a DNS name or *.domain suffix")
        if not isinstance(self.ports, tuple) or not self.ports or len(self.ports) > 32:
            raise ValueError("egress ports must be a non-empty tuple of at most 32 ports")
        if any(
            not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535
            for port in self.ports
        ) or len(set(self.ports)) != len(self.ports):
            raise ValueError("egress ports must be unique integers from 1 to 65535")
        object.__setattr__(self, "host_pattern", pattern)

    def matches(self, hostname: str, port: int) -> bool:
        host = hostname.lower().rstrip(".")
        if port not in self.ports:
            return False
        if self.host_pattern.startswith("*."):
            suffix = self.host_pattern[1:]
            return host.endswith(suffix) and host != self.host_pattern[2:]
        return host == self.host_pattern


@dataclass(frozen=True)
class ProjectEgressPolicy:
    scope: str
    rules: tuple[EgressRule, ...]
    default_deny: bool = True

    def __post_init__(self):
        if not isinstance(self.scope, str) or not self.scope.strip() or len(self.scope) > 256:
            raise ValueError("egress policy scope must be a bounded non-empty string")
        if self.default_deny is not True:
            raise ValueError("AEGIS egress policies must use default-deny")
        if not isinstance(self.rules, tuple) or len(self.rules) > 64:
            raise ValueError("egress rules must be a tuple of at most 64 entries")
        if any(not isinstance(rule, EgressRule) for rule in self.rules):
            raise ValueError("egress rules must contain EgressRule values")
        identities = [(rule.host_pattern, rule.ports) for rule in self.rules]
        if len(set(identities)) != len(identities):
            raise ValueError("duplicate egress rules are not allowed")

    @classmethod
    def from_config(cls, scope: str, value: object) -> "ProjectEgressPolicy":
        if not isinstance(value, dict) or set(value) != {"allow"}:
            raise ValueError("egress_policy must contain only an allow list")
        raw = value["allow"]
        if not isinstance(raw, list) or len(raw) > 64:
            raise ValueError("egress_policy.allow must be a list of at most 64 rules")
        rules = []
        for item in raw:
            if (
                not isinstance(item, dict)
                or set(item) != {"host", "ports"}
                or not isinstance(item["host"], str)
                or not isinstance(item["ports"], list)
            ):
                raise ValueError("each egress rule requires host and ports")
            rules.append(EgressRule(item["host"], tuple(item["ports"])))
        return cls(scope=scope, rules=tuple(rules), default_deny=True)

    def to_config(self) -> dict:
        return {
            "allow": [
                {"host": rule.host_pattern, "ports": list(rule.ports)}
                for rule in self.rules
            ]
        }

    def allows(self, hostname: str, port: int) -> bool:
        return any(rule.matches(hostname, port) for rule in self.rules)

    def connect(self, hostname: str, port: int, *, timeout: float = 8.0) -> socket.socket:
        host = hostname.lower().rstrip(".")
        if not self.allows(host, port):
            raise EgressPolicyError("destination is not allow-listed by project policy")
        try:
            answers = _getaddrinfo_with_timeout(host, port, timeout=min(timeout, 5.0))
        except OSError as exc:
            raise EgressPolicyError("destination DNS resolution failed") from exc
        addresses = []
        for answer in answers:
            address = ipaddress.ip_address(answer[4][0].split("%", 1)[0])
            if not address.is_global:
                raise EgressPolicyError("destination resolves to a non-public IP address")
            if address not in addresses:
                addresses.append(address)
        if not addresses:
            raise EgressPolicyError("destination has no public address")
        last_error = None
        for address in addresses:
            try:
                return socket.create_connection((str(address), port), timeout=timeout)
            except OSError as exc:
                last_error = exc
        raise EgressPolicyError("all allowed destination addresses are unreachable") from last_error


class _ProxyTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128

    def __init__(
        self, address, handler, *, policy, client_networks, idle_timeout,
        max_connections=128,
    ):
        self.policy = policy
        self.client_networks = tuple(ipaddress.ip_network(item, strict=False) for item in client_networks)
        self.idle_timeout = idle_timeout
        if not self.client_networks:
            raise ValueError("egress proxy requires at least one allowed client network")
        if (
            not isinstance(max_connections, int)
            or isinstance(max_connections, bool)
            or not 1 <= max_connections <= 4096
        ):
            raise ValueError("max_connections must be an integer from 1 to 4096")
        self._slots = threading.BoundedSemaphore(max_connections)
        super().__init__(address, handler)

    def _reject_overload(self, request):
        try:
            request.sendall(
                b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n"
                b"Content-Length: 17\r\n\r\nproxy overloaded\n"
            )
        except OSError:
            pass
        try:
            self.shutdown_request(request)
        except OSError:
            pass

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            self._reject_overload(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._slots.release()
            # Thread creation can fail when a container's pids limit is reached;
            # fail closed with an explicit 503 instead of an empty connection.
            self._reject_overload(request)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


class _ProxyHandler(socketserver.BaseRequestHandler):
    MAX_HEADER_BYTES = 16 * 1024

    def _reply(self, status: int, reason: str):
        body = (reason + "\n").encode("utf-8")
        self.request.sendall(
            f"HTTP/1.1 {status} {reason}\r\nConnection: close\r\n"
            f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body
        )

    @staticmethod
    def _authority(value: str) -> tuple[str, int]:
        if value.startswith("["):
            end = value.find("]")
            if end < 0 or value[end + 1:end + 2] != ":":
                raise EgressPolicyError("malformed IPv6 destination authority")
            host, port_text = value[1:end], value[end + 2:]
        else:
            if ":" not in value:
                raise EgressPolicyError("destination authority must include a port")
            host, port_text = value.rsplit(":", 1)
        try:
            port = int(port_text)
        except ValueError as exc:
            raise EgressPolicyError("destination port is invalid") from exc
        if not host or not 1 <= port <= 65535:
            raise EgressPolicyError("destination authority is invalid")
        return host, port

    def _relay(self, upstream: socket.socket):
        client = self.request
        client.settimeout(self.server.idle_timeout)
        upstream.settimeout(self.server.idle_timeout)
        peers = (client, upstream)
        while True:
            readable, _, exceptional = select.select(
                peers, (), peers, self.server.idle_timeout
            )
            if exceptional or not readable:
                return
            for source in readable:
                destination = upstream if source is client else client
                try:
                    data = source.recv(65536)
                except OSError:
                    return
                if not data:
                    return
                try:
                    destination.sendall(data)
                except OSError:
                    return

    def handle(self):
        client_ip = ipaddress.ip_address(self.client_address[0].split("%", 1)[0])
        if not any(client_ip in network for network in self.server.client_networks):
            self._reply(403, "Forbidden")
            return
        self.request.settimeout(5.0)
        received = bytearray()
        while b"\r\n\r\n" not in received and len(received) <= self.MAX_HEADER_BYTES:
            chunk = self.request.recv(4096)
            if not chunk:
                return
            received.extend(chunk)
        if len(received) > self.MAX_HEADER_BYTES or b"\r\n\r\n" not in received:
            self._reply(431, "Request Header Fields Too Large")
            return
        header, remainder = bytes(received).split(b"\r\n\r\n", 1)
        upstream = None
        try:
            lines = header.decode("iso-8859-1").split("\r\n")
            method, target, version = lines[0].split(" ", 2)
            if version not in {"HTTP/1.0", "HTTP/1.1"}:
                raise EgressPolicyError("unsupported HTTP version")
            headers = [line for line in lines[1:] if ":" in line]
            if method.upper() == "CONNECT":
                host, port = self._authority(target)
                upstream = self.server.policy.connect(host, port)
                self.request.sendall(
                    b"HTTP/1.1 200 Connection Established\r\n"
                    b"Proxy-Agent: AEGIS-Egress\r\n\r\n"
                )
                if remainder:
                    upstream.sendall(remainder)
                self._relay(upstream)
                return
            from urllib.parse import urlsplit
            parsed = urlsplit(target)
            if parsed.scheme.lower() != "http" or not parsed.hostname:
                raise EgressPolicyError("only HTTP absolute-form and HTTPS CONNECT are supported")
            host = parsed.hostname
            port = parsed.port or 80
            upstream = self.server.policy.connect(host, port)
            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query
            outgoing = [f"{method} {path} {version}"]
            has_host = False
            for line in headers:
                name = line.split(":", 1)[0].strip().lower()
                if name in {"proxy-authorization", "proxy-connection"}:
                    continue
                if name == "host":
                    has_host = True
                outgoing.append(line)
            if not has_host:
                outgoing.append(f"Host: {host}" if port == 80 else f"Host: {host}:{port}")
            upstream.sendall(("\r\n".join(outgoing) + "\r\n\r\n").encode("iso-8859-1"))
            if remainder:
                upstream.sendall(remainder)
            self._relay(upstream)
        except (EgressPolicyError, ValueError, UnicodeError):
            try:
                self._reply(403, "Forbidden")
            except OSError:
                pass
        except OSError:
            try:
                self._reply(502, "Bad Gateway")
            except OSError:
                pass
        finally:
            if upstream is not None:
                try:
                    upstream.close()
                except OSError:
                    pass


class EgressProxyServer:
    """Threaded per-project HTTP CONNECT proxy with default-deny policy."""

    def __init__(
        self, policy: ProjectEgressPolicy, *,
        host: str = "0.0.0.0", port: int = 3128,
        client_networks: tuple[str, ...],
        idle_timeout: float = 120.0,
        max_connections: int = 128,
    ):
        if not isinstance(policy, ProjectEgressPolicy):
            raise TypeError("policy must be a ProjectEgressPolicy")
        if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
            raise ValueError("proxy port must be between 1 and 65535")
        if idle_timeout <= 0:
            raise ValueError("idle_timeout must be positive")
        self.server = _ProxyTCPServer(
            (host, port), _ProxyHandler, policy=policy,
            client_networks=client_networks, idle_timeout=idle_timeout,
            max_connections=max_connections,
        )
        self._thread = None

    @property
    def address(self):
        return self.server.server_address

    def serve_forever(self):
        self.server.serve_forever(poll_interval=0.25)

    def serve_in_thread(self):
        if self._thread is not None and self._thread.is_alive():
            return self._thread
        self._thread = threading.Thread(target=self.serve_forever, daemon=True)
        self._thread.start()
        return self._thread

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2)

    @classmethod
    def from_environment(cls):
        raw = os.environ.get("AEGIS_EGRESS_POLICY_JSON", "")
        client_networks = tuple(
            item.strip() for item in os.environ.get("AEGIS_EGRESS_CLIENT_CIDRS", "").split(",")
            if item.strip()
        )
        try:
            value = json.loads(raw)
            if not isinstance(value, dict):
                raise ValueError("policy must be an object")
            scope = value.pop("scope")
            policy = ProjectEgressPolicy.from_config(scope, value)
            port = int(os.environ.get("AEGIS_EGRESS_PORT", "3128"))
            max_connections = int(os.environ.get("AEGIS_EGRESS_MAX_CONNECTIONS", "128"))
        except (ValueError, TypeError, KeyError, json.JSONDecodeError) as exc:
            raise RuntimeError("invalid egress proxy environment configuration") from exc
        return cls(
            policy, port=port, client_networks=client_networks,
            max_connections=max_connections,
        )


def main():
    server = EgressProxyServer.from_environment()
    try:
        server.serve_forever()
    finally:
        server.close()


if __name__ == "__main__":
    main()
