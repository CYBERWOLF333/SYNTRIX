#!/usr/bin/env python3
"""Exercise the release workflow on ephemeral 127.0.0.1 fixtures only."""
import argparse
import contextlib
import json
import os
from pathlib import Path
import shutil
import socketserver
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class WebFixture(BaseHTTPRequestHandler):
    server_version = "SYNTRIX-Loopback-Fixture"
    sys_version = ""

    def do_HEAD(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *_):
        pass


class DatagramFixture(socketserver.BaseRequestHandler):
    def handle(self):
        _, sock = self.request
        sock.sendto(b"syntrix-loopback-fixture", self.client_address)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", default="target/release/syntrix", type=Path)
    parser.add_argument("--examples", type=Path, help="create this new directory with exported reports")
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    env = dict(os.environ)
    for key in ("SYNTRIX_SCOPE", "NVD_API_KEY", "GITHUB_TOKEN"):
        env.pop(key, None)
    with contextlib.ExitStack() as stack:
        work = Path(stack.enter_context(tempfile.TemporaryDirectory()))

        def run(*parts):
            subprocess.run(
                [binary, "--audit-log", "smoke.log", *parts],
                cwd=work, env=env, check=True, stdout=subprocess.DEVNULL, timeout=30,
            )

        def serve(server):
            stack.enter_context(server)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            stack.callback(thread.join, 2)
            stack.callback(server.shutdown)
            return str(server.server_address[1])

        tcp = serve(ThreadingHTTPServer(("127.0.0.1", 0), WebFixture))
        udp = serve(socketserver.UDPServer(("127.0.0.1", 0), DatagramFixture))
        run("scan", "127.0.0.1", "--skip-discovery", "--no-dns", "--profile", "safe", "--quiet",
            "--fingerprint", "-p", tcp, "--udp-ports", udp, "-o", "scan.json")
        scan = json.loads((work / "scan.json").read_bytes())
        ports = {p["transport"]: p for p in scan["hosts"][0]["ports"]}
        assert scan["completed"] and scan["stats"]["ports_open"] == 2
        assert ports["tcp"]["service"]["protocol"] == "http"
        assert ports["udp"]["state"] == "open"
        run("enumerate", "scan.json", "-o", "inventory.json")
        run("assess", "scan.json", "-o", "findings.json")
        run("risk", "findings.json", "-o", "priorities.json")
        exports = []
        for format, ext in (("json", "json"), ("csv", "csv"), ("markdown", "md"), ("html", "html")):
            name = f"assessment.{ext}"
            run("report", "scan.json", "--inventory", "inventory.json", "--findings", "findings.json",
                "--risk", "priorities.json", "--format", format, "-o", name)
            exports.append(work / name)
        if args.examples:
            args.examples.mkdir(parents=True, exist_ok=False)
            for item in exports:
                # Copy only redacted views; do not publish raw scan or log data.
                shutil.copyfile(item, args.examples / item.name)
        print("Release smoke: confirmed TCP and UDP, HTTP identification, offline inventory/assessment/risk, and all four export formats.")


if __name__ == "__main__":
    main()
