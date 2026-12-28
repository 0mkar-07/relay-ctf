"""Unified Vercel Python serverless entrypoint routing /api/start and /api/answer."""

import json
import sys
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import parse_qs, urlparse

ROOT_DIR = str(Path(__file__).resolve().parent.parent)
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

import strings
from api import answer as api_answer
from api import start as api_start

MAX_BODY_BYTES = 8192


def _send_json(req: BaseHTTPRequestHandler, status: int, payload: dict) -> None:
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    req.send_response(status)
    req.send_header("Content-Type", "application/json; charset=utf-8")
    req.send_header("Content-Length", str(len(body)))
    req.send_header("Cache-Control", "no-store")
    req.end_headers()
    req.wfile.write(body)


def _busted(status: int = 403) -> tuple[int, dict]:
    return status, {"status": "busted", "message": strings.FAIL_MESSAGE}


class handler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/")
        qs = parse_qs(parsed.query)
        route = (qs.get("route") or [""])[0].strip("/")

        raw_len = self.headers.get("Content-Length")
        body = b""
        if raw_len is not None:
            try:
                content_len = int(raw_len)
            except ValueError:
                _send_json(self, *_busted(400))
                return
            if content_len < 0 or content_len > MAX_BODY_BYTES:
                _send_json(self, *_busted(413 if content_len > MAX_BODY_BYTES else 400))
                return
            if content_len > 0:
                body = self.rfile.read(content_len)

        if path == "/api/start" or route == "start":
            status, payload = api_start.handle_start()
            _send_json(self, status, payload)
            return

        if path == "/api/answer" or route == "answer":
            if not body:
                _send_json(self, *_busted(400))
                return
            try:
                data = json.loads(body.decode("utf-8"))
            except Exception:
                _send_json(self, *_busted(400))
                return
            status, payload = api_answer.handle_answer(data)
            _send_json(self, status, payload)
            return

        _send_json(self, 404, {"status": "busted", "message": "Not Found"})

    def log_message(self, format: str, *args) -> None:
        return
