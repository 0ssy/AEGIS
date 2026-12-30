"""Fixed-destination TCP relay for a single AEGIS workload port."""
import argparse
import socket
import socketserver
import threading


class RelayHandler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            with socket.create_connection(self.server.target, timeout=10) as upstream:
                self.request.settimeout(None)
                upstream.settimeout(None)
                endpoints = (self.request, upstream)
                done = threading.Event()

                def copy(source, destination):
                    try:
                        while not done.is_set():
                            chunk = source.recv(65536)
                            if not chunk:
                                break
                            destination.sendall(chunk)
                    except OSError:
                        pass
                    finally:
                        done.set()
                        for endpoint in endpoints:
                            try:
                                endpoint.shutdown(socket.SHUT_RDWR)
                            except OSError:
                                pass

                workers = [
                    threading.Thread(target=copy, args=(self.request, upstream), daemon=True),
                    threading.Thread(target=copy, args=(upstream, self.request), daemon=True),
                ]
                for worker in workers:
                    worker.start()
                for worker in workers:
                    worker.join()
        except OSError:
            return


class RelayServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address, target):
        self.target = target
        self._slots = threading.BoundedSemaphore(128)
        super().__init__(address, RelayHandler)

    def process_request(self, request, client_address):
        self._slots.acquire()
        try:
            super().process_request(request, client_address)
        except Exception:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--target-host", required=True)
    parser.add_argument("--target-port", required=True, type=int)
    parser.add_argument("--listen-port", required=True, type=int)
    args = parser.parse_args()
    if not (1 <= args.target_port <= 65535 and 1 <= args.listen_port <= 65535):
        parser.error("ports must be between 1 and 65535")
    with RelayServer(("0.0.0.0", args.listen_port), (args.target_host, args.target_port)) as server:
        server.serve_forever(poll_interval=0.25)


if __name__ == "__main__":
    main()
