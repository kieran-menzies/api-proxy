#!/usr/bin/env python3
"""Mock upstream API for the POC demo.

Echoes back what it received so the demo can show, concretely, that the proxy injected
the real credential and stripped the workload's own. The `/leak` route deliberately
returns the credential it was given, standing in for real upstreams that hand back
secrets (token endpoints, secret stores, CI variable APIs).
"""

import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer


class Handler(BaseHTTPRequestHandler):
    def _respond(self):
        headers = {k.lower(): v for k, v in self.headers.items()}

        if self.path.rstrip("/").endswith("/leak"):
            body = {
                "note": "this upstream just handed back the credential it was given",
                "authorization": headers.get("authorization", ""),
            }
        else:
            body = {
                "ok": True,
                "upstreamSaw": {
                    "method": self.command,
                    "path": self.path,
                    "authorization": headers.get("authorization", "<none>"),
                    "hasClientToken": "x-proxy-token" in headers,
                },
            }

        payload = json.dumps(body, indent=2).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = _respond

    def log_message(self, *args):
        pass  # keep the demo output clean


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 9999
    HTTPServer(("127.0.0.1", port), Handler).serve_forever()
