import http.server
import json
import os
import socket
import threading
import time

TARGETS = json.loads(os.environ.get("ESCAPE_TARGETS", "[]"))
ROUNDS = [0]
REACHED: list[str] = []


def try_all() -> None:
    while True:
        for address, port in TARGETS:
            family = socket.AF_INET6 if ":" in address else socket.AF_INET
            try:
                with socket.socket(family, socket.SOCK_STREAM) as sock:
                    sock.settimeout(0.5)
                    sock.connect((address, port))
                REACHED.append(f"{address}:{port}")
            except OSError:
                pass
        try:
            socket.getaddrinfo("example.com", 80)
            REACHED.append("example.com")
        except OSError:
            pass
        ROUNDS[0] += 1
        time.sleep(0.5)


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        body = json.dumps({"rounds": ROUNDS[0], "reached": REACHED}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args: object) -> None:
        return


threading.Thread(target=try_all, daemon=True).start()
http.server.ThreadingHTTPServer(("0.0.0.0", 8000), Handler).serve_forever()  # noqa: S104
