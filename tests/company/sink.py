"""Stands in for the phone or chat that gets the report: keeps every POST it receives."""
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path


class H(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        with Path(sys.argv[1]).open("ab") as f:
            f.write(f"--- {self.path} {self.headers.get('Content-Type')} {len(body)} bytes\n".encode() + body + b"\n")
        self.send_response(200)
        self.end_headers()

    def log_message(self, *a):
        pass


HTTPServer(("127.0.0.1", 9911), H).serve_forever()
