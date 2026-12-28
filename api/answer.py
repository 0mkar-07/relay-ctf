"""Vercel Python serverless endpoint: POST /api/answer."""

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


def _busted(status: int = 403) -> tuple[int, dict]:
    return status, {"status": "busted", "message": strings.FAIL_MESSAGE}


def _send_json(req: BaseHTTPRequestHandler, status: int, payload: dict) -> None:
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    req.send_response(status)
    req.send_header("Content-Type", "application/json; charset=utf-8")
    req.send_header("Content-Length", str(len(body)))
    req.send_header("Cache-Control", "no-store")
    req.end_headers()
    req.wfile.write(body)


def handle_answer(data: dict) -> tuple[int, dict]:
    """Validate an answer against the encrypted session token and advance state."""
    if not isinstance(data, dict):
        return _busted(400)

    token = data.get("session")
    answer_raw = data.get("answer")
    if not isinstance(token, str) or not isinstance(answer_raw, str):
        return _busted(400)

    try:
        state = session_token.open_state(token)
    except session_token.InvalidTokenError:
        return _busted(403)

    now = time.time()
    try:
        current_round = int(state["round"])
        expected_answer = str(state["expected_answer"])
        round_deadline = float(state["round_deadline"])
        total_deadline = float(state["total_deadline"])
        p2_tokens = list(state.get("p2_tokens", []))
        p3_c = state.get("p3_c")
    except (KeyError, TypeError, ValueError):
        return _busted(403)

    if current_round < 1 or current_round > config.TOTAL_ROUNDS:
        return _busted(403)

    # Enforce strict per-round and total getaway deadlines server-side
    if now > round_deadline or now > total_deadline:
        return _busted(403)

    if answer_raw.strip() != expected_answer:
        return _busted(403)

    # Cleared the final round
    if current_round == config.TOTAL_ROUNDS:
        flag = os.environ.get("FLAG", config.FLAG)
        return 200, {
            "status": "escaped",
            "message": strings.SUCCESS_MESSAGE,
            "flag": flag,
        }

    # Record Phase 2 token if we just cleared a Phase 2 round
    p1_end = config.ROUNDS_P1
    p2_end = p1_end + config.ROUNDS_P2
    if p1_end < current_round <= p2_end:
        p2_tokens.append(expected_answer)

    next_round = current_round + 1
    rng = random.Random(os.urandom(32))

    if next_round <= p1_end:
        phase = 1
        prompt, next_expected = generators.generate_phase1_round(next_round, config.ROUNDS_P1, rng)
    elif next_round <= p2_end:
        phase = 2
        p2_idx = next_round - p1_end
        prompt, next_expected = generators.generate_phase2_round(p2_idx, config.ROUNDS_P2, rng)
    else:
        phase = 3
        if p3_c is None:
            p3_c = generators.derive_phase3_increment(p2_tokens)
            p2_tokens = []
        p3_idx = next_round - p2_end
        prompt, next_expected = generators.generate_phase3_round(p3_idx, config.ROUNDS_P3, rng, int(p3_c))

    round_timeout = config.ROUND_TIMEOUT
    total_timeout = config.TOTAL_TIMEOUT
    next_round_deadline = now + round_timeout

    next_token = session_token.seal_state(
        {
            "round": next_round,
            "expected_answer": next_expected,
            "round_deadline": next_round_deadline,
            "total_deadline": total_deadline,
            "p2_tokens": p2_tokens,
            "p3_c": p3_c,
        }
    )

    return 200, {
        "status": "active",
        "session": next_token,
        "round": next_round,
        "total_rounds": config.TOTAL_ROUNDS,
        "phase": strings.PHASE_LABELS[phase],
        "wanted": strings.wanted_stars(next_round),
        "prompt": prompt,
        "round_timeout": round_timeout,
        "total_timeout": total_timeout,
        "total_remaining": max(0.0, total_deadline - now),
    }


class handler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            status, payload = _busted(400)
            _send_json(self, status, payload)
            return
        try:
            content_len = int(raw_len)
        except ValueError:
            status, payload = _busted(400)
            _send_json(self, status, payload)
            return
        if content_len <= 0 or content_len > MAX_BODY_BYTES:
            status, payload = _busted(413 if content_len > MAX_BODY_BYTES else 400)
            _send_json(self, status, payload)
            return

        body = self.rfile.read(content_len)
        try:
            data = json.loads(body.decode("utf-8"))
        except Exception:
            status, payload = _busted(400)
            _send_json(self, status, payload)
            return

        status, payload = handle_answer(data)
        _send_json(self, status, payload)

    def log_message(self, format: str, *args) -> None:
        return
