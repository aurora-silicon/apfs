#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Exercise the stub's real curl reader against a generated HTTPS object."""

from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import ssl
import subprocess
import tempfile
import threading

ROOT = Path(__file__).resolve().parents[2]
SIZE = 4 << 20
START = 1024
WINDOW = 256 << 10
END = START + WINDOW - 1
REQUESTS = Counter()


class Server(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_HEAD(self):
        self.send_response(200)
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("Content-Length", str(SIZE))
        self.end_headers()

    def do_GET(self):
        case = self.path[1:]
        if self.headers.get("Range") == "bytes=0-0":
            self.send_response(206)
            self.send_header("Content-Range", f"bytes 0-0/{SIZE}")
            self.send_header("Content-Length", "1")
            self.end_headers()
            self.wfile.write(b"x")
            return
        REQUESTS[case] += 1
        if self.headers.get("Range") != f"bytes={START}-{END}":
            self.send_error(400)
            return
        if case.startswith("redirect"):
            self.send_response(302)
            # Only the final response may satisfy the check.
            self.send_header("Content-Range", f"bytes {START}-{END}/{SIZE}")
            self.send_header("Location", "/shift" if case == "redirect-bad" else "/ok")
            self.end_headers()
            return

        full = case in ("ignore", "unbounded")
        length = SIZE if full else WINDOW
        if full or case == "wrong-status":
            self.send_response(200)
        else:
            self.send_response(206)
            first = 0 if case == "shift" else START
            total = SIZE + 1 if case == "changed" else SIZE
            self.send_header("Content-Range", f"bytes {first}-{first+WINDOW-1}/{total}")
        if case != "unbounded":
            self.send_header("Content-Length", str(length))
        self.end_headers()
        if case == "retry" and REQUESTS[case] == 1:
            self.wfile.write(b"short")
            return
        try:
            self.wfile.write(b"x" * length)
        except OSError:
            if not full:
                raise


def exercise(directory, port):
    probe = directory / "probe"
    subprocess.run(
        ["rustc", "--edition=2024", "-o", probe, "-"],
        cwd=ROOT, check=True, text=True, input=r"""
        #[path = "crates/aurora-stub/src/source.rs"]
        mod source;
        fn main() {
            let object = source::open(&std::env::args().nth(1).unwrap()).unwrap();
            assert_eq!(object.len(), 4 << 20);
            let mut buf = [0; 64];
            match object.read_at(1024, &mut buf) {
                Ok(()) => { assert_eq!(buf, [b'x'; 64]); println!("ok"); }
                Err(e) => { assert_eq!(buf, [0; 64]); println!("refused: {e}"); }
            }
        }
        """,
    )
    env = dict(os.environ, CURL_CA_BUNDLE=str(directory / "cert.pem"),
               NO_PROXY="127.0.0.1", no_proxy="127.0.0.1")
    for case in ("ok", "retry", "wrong-status", "shift", "changed", "ignore",
                 "unbounded", "redirect", "redirect-bad"):
        REQUESTS.clear()
        result = subprocess.check_output(
            [probe, f"https://127.0.0.1:{port}/{case}"], env=env, text=True, timeout=20
        ).strip()
        expected = Counter({case: 2 if case == "retry" else 1})
        if case.startswith("redirect"):
            expected["shift" if case == "redirect-bad" else "ok"] += 1
        print(case, result, REQUESTS)
        if REQUESTS != expected or (result == "ok") != (case in ("ok", "retry", "redirect")):
            raise AssertionError(case)


def main():
    with tempfile.TemporaryDirectory() as tmp, ThreadingHTTPServer(("127.0.0.1", 0), Server) as srv:
        directory = Path(tmp)
        cert, key = directory / "cert.pem", directory / "key.pem"
        subprocess.run(
            ["openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048",
             "-keyout", key, "-out", cert, "-days", "1", "-subj", "/CN=localhost",
             "-addext", "subjectAltName=IP:127.0.0.1"],
            stderr=subprocess.PIPE, check=True,
        )
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        worker = threading.Thread(target=srv.serve_forever)
        worker.start()
        try:
            exercise(directory, srv.server_port)
        finally:
            srv.shutdown()
            worker.join()


if __name__ == "__main__":
    main()
