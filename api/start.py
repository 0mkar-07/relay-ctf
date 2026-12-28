"""Vercel Python serverless endpoint: POST /api/start."""

import json
import os
import random
import sys
import time
from http.server import BaseHTTPRequestHandler
from pathlib import Path

ROOT_DIR = str(Path(__file__).resolve().parent.parent)
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

import config
import generators
import session_token
import strings

MAX_BODY_BYTES = 8192


def _send_json(req: BaseHTTPRequestHandler, status: int, payload: dict) -> None:
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    req.send_response(status)
    req.send_header("Content-Type", "application/json; charset=utf-8")
    req.send_header("Content-Length", str(len(body)))
    req.send_header("Cache-Control", "no-store")
    req.end_headers()
    req.wfile.write(body)


def handle_start() -> tuple[int, dict]:
    """Create a fresh Relay session starting at Round 1."""
    now = time.time()
    rng = random.Random(os.urandom(32))
    prompt, expected = generators.generate_phase1_round(1, config.ROUNDS_P1, rng)

    round_timeout = config.ROUND_TIMEOUT
    total_timeout = config.TOTAL_TIMEOUT
    round_deadline = now + round_timeout
    total_deadline = now + total_timeout

    token = session_token.seal_state(
        {
            "round": 1,
            "expected_answer": expected,
            "round_deadline": round_deadline,
            "total_deadline": total_deadline,
            "p2_tokens": [],
            "p3_c": None,
        }
    )

    return 200, {
        "status": "active",
        "session": token,
        "round": 1,
        "total_rounds": config.TOTAL_ROUNDS,
        "phase": strings.PHASE_LABELS[1],
        "wanted": strings.wanted_stars(1),
        "prompt": prompt,
        "round_timeout": round_timeout,
        "total_timeout": total_timeout,
        "total_remaining": total_timeout,
    }


class handler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        raw_len = self.headers.get("Content-Length")
        if raw_len is not None:
            try:
                content_len = int(raw_len)
            except ValueError:
                _send_json(self, 400, {"status": "busted", "message": strings.FAIL_MESSAGE})
                return
            if content_len < 0 or content_len > MAX_BODY_BYTES:
                _send_json(self, 413, {"status": "busted", "message": strings.FAIL_MESSAGE})
                return
            if content_len > 0:
                self.rfile.read(content_len)

        status, payload = handle_start()
        _send_json(self, status, payload)

    def log_message(self, format: str, *args) -> None:
        return
