"""A local web interface: python -m awsassess.gui

It listens on this computer only. Every request to the API needs the random
token printed at start-up, and the Host header must be this computer, so other
web pages cannot drive it. Access keys typed into it stay in memory for the run
and are never written anywhere.
"""

from __future__ import annotations

import argparse
import base64
import json
import secrets
import shutil
import tempfile
import threading
import webbrowser
from datetime import datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from awsassess import __version__, engine, protect, review, wordreport

_STATIC = {"/": ("index.html", "text/html; charset=utf-8"), "/app.js": ("app.js", "text/javascript; charset=utf-8"),
           "/style.css": ("style.css", "text/css; charset=utf-8")}
_MAX_BODY = 30 * 1024 * 1024


class App:
    """The one run the interface works on."""

    def __init__(self, out: Path, session_factory=None):
        self.out = Path(out)
        self.token = secrets.token_urlsafe(24)
        self.lock = threading.Lock()
        self.state, self.error, self.log = "idle", "", []
        self.result = self.benchmark = None
        self.files: dict[str, Path] = {}
        self.session_factory = session_factory or _session

    def setup(self) -> dict:
        try:
            import boto3

            profiles = boto3.session.Session().available_profiles
        except Exception:  # a broken config file must not stop the page from loading
            profiles = []
        return {"version": __version__, "profiles": profiles, "trivy": bool(shutil.which("trivy")),
                "out": str(self.out), "min_password": protect.MIN_PASSWORD}

    def start(self, request: dict) -> None:
        options = engine.Options(
            regions=[r for r in str(request.get("regions", "")).replace(",", " ").split()] or None,
            level=1 if str(request.get("level")) == "1" else 2,
            benchmark=bool(request.get("benchmark", True)), active=bool(request.get("active")),
            authorised_by=str(request.get("authorised_by", "")), inside=bool(request.get("inside")),
            logging_profile=str(request.get("logging_profile", "")),
            logging_role=str(request.get("logging_role", "")).strip())
        options.check()
        session = self.session_factory(request.get("auth") or {})
        with self.lock:
            if self.state == "running":
                raise ValueError("a run is already in progress")
            self.state, self.error, self.log = "running", "", []
            self.result = self.benchmark = None
            self.files = {}
        threading.Thread(target=self._run, args=(session, options), daemon=True).start()

    def _run(self, session, options) -> None:
        try:
            result, benchmark = engine.collect(session, options, on_progress=self.log.append)
            self.result, self.benchmark, self.state = result, benchmark, "done"
        except Exception as exc:
            self.error, self.state = f"{type(exc).__name__}: {exc}", "failed"

    def results(self) -> dict:
        if self.result is None:
            raise ValueError("there is no finished run")
        findings = [{**f, "key": review.key(f), "proof": f.get("proof", [])} for f in self.result["findings"]]
        return {"account": self.result["account"], "findings": findings, "not_checked": self.result["not_checked"],
                "controls": (self.benchmark or {}).get("results", [])}

    def report(self, request: dict) -> list[str]:
        if self.result is None:
            raise ValueError("there is no finished run")
        given = {k: str(v) for k, v in (request.get("engagement") or {}).items()
                 if k in wordreport.DEFAULTS and k != "logo" and str(v).strip()}
        info = {**wordreport.DEFAULTS, **given}
        password = str(request.get("password", ""))
        if password and len(password) < protect.MIN_PASSWORD:
            raise ValueError(f"the archive password needs at least {protect.MIN_PASSWORD} characters")
        folder = self.out / f"{self.result['account']}-{datetime.now():%Y%m%d-%H%M%S-%f}"
        folder.mkdir(parents=True, mode=0o700)
        with tempfile.TemporaryDirectory() as scratch:
            template = None
            if request.get("template"):
                template = Path(scratch) / "template.docx"
                template.write_bytes(base64.b64decode(request["template"]))
            paths = engine.write(self.result, self.benchmark, folder / "aws-report.html", info=info,
                                 template=template, edits=request.get("edits") or {},
                                 attestations=request.get("attestations") or {})
        protect.restrict(paths)
        if password:
            paths = [protect.encrypt(paths, folder / "aws-reports.zip", password)]
        self.files = {p.name: p for p in paths}
        return sorted(self.files)


def _session(auth: dict):
    import boto3

    if auth.get("mode") == "keys":
        if not auth.get("key") or not auth.get("secret"):
            raise ValueError("enter the access key ID and the secret access key")
        return boto3.Session(aws_access_key_id=auth["key"].strip(), aws_secret_access_key=auth["secret"].strip(),
                             aws_session_token=(auth.get("token") or "").strip() or None)
    return boto3.Session(profile_name=auth.get("profile") or None)


def handler(app: App):
    class Handler(BaseHTTPRequestHandler):
        server_version = "awsassess"
        sys_version = ""

        def log_message(self, *args):  # addresses carry the token
            pass

        def _send(self, status, body: bytes, kind: str, extra: dict | None = None):
            self.send_response(status)
            for name, value in {
                    "Content-Type": kind, "Content-Length": str(len(body)), "Cache-Control": "no-store",
                    "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
                    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; base-uri 'none'",
                    **(extra or {})}.items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, value, status=HTTPStatus.OK):
            self._send(status, json.dumps(value).encode(), "application/json")

        def _local(self) -> bool:
            port = self.server.server_address[1]
            return self.headers.get("Host") in (f"127.0.0.1:{port}", f"localhost:{port}")

        def _allowed(self, token: str) -> bool:
            return secrets.compare_digest(token.encode(), app.token.encode())

        def do_GET(self):
            if not self._local():
                return self._json({"error": "forbidden"}, HTTPStatus.FORBIDDEN)
            url = urlparse(self.path)
            if url.path in _STATIC:
                name, kind = _STATIC[url.path]
                return self._send(HTTPStatus.OK, (Path(__file__).parent / name).read_bytes(), kind)
            query = parse_qs(url.query)
            if url.path == "/api/download":
                path = app.files.get(query.get("name", [""])[0])
                if not self._allowed(query.get("token", [""])[0]) or path is None:
                    return self._json({"error": "forbidden"}, HTTPStatus.FORBIDDEN)
                return self._send(HTTPStatus.OK, path.read_bytes(), "application/octet-stream",
                                  {"Content-Disposition": f'attachment; filename="{path.name}"'})
            if not self._allowed(self.headers.get("X-Token", "")):
                return self._json({"error": "forbidden"}, HTTPStatus.FORBIDDEN)
            try:
                if url.path == "/api/setup":
                    return self._json(app.setup())
                if url.path == "/api/status":
                    return self._json({"state": app.state, "error": app.error, "log": app.log[-200:]})
                if url.path == "/api/results":
                    return self._json(app.results())
            except ValueError as exc:
                return self._json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
            return self._json({"error": "not found"}, HTTPStatus.NOT_FOUND)

        def do_POST(self):
            if not self._local() or not self._allowed(self.headers.get("X-Token", "")):
                return self._json({"error": "forbidden"}, HTTPStatus.FORBIDDEN)
            try:
                length = int(self.headers.get("Content-Length", 0))
                if not 0 <= length <= _MAX_BODY:
                    raise ValueError("request too large")
                request = json.loads(self.rfile.read(length) or b"{}")
                if self.path == "/api/run":
                    app.start(request)
                    return self._json({"state": "running"})
                if self.path == "/api/report":
                    return self._json({"files": app.report(request), "folder": str(app.out)})
                return self._json({"error": "not found"}, HTTPStatus.NOT_FOUND)
            except Exception as exc:  # show the reason on the page
                return self._json({"error": str(exc) or type(exc).__name__}, HTTPStatus.BAD_REQUEST)

    return Handler


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="awsassess.gui", description="Local web interface for the assessment.")
    parser.add_argument("--port", type=int, default=0, help="port on 127.0.0.1 (default: any free one)")
    parser.add_argument("--out", type=Path, default=Path.home() / "aws-cis-reports",
                        help="folder for reports (default: ~/aws-cis-reports)")
    parser.add_argument("--no-browser", action="store_true", help="only print the address")
    args = parser.parse_args(argv)
    app = App(args.out)
    server = ThreadingHTTPServer(("127.0.0.1", args.port), handler(app))
    address = f"http://127.0.0.1:{server.server_address[1]}/#{app.token}"
    print(f"Open {address}\nPress Ctrl+C to stop.", flush=True)
    if not args.no_browser:
        webbrowser.open(address)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0
