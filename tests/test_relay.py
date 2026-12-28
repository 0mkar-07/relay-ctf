"""Unit, integration, and security hygiene tests for Relay v2 (Vercel web + generators + solver)."""

import random
import re
import time
from pathlib import Path

import config
import generators
import session_token
import solve
import strings
from api import answer as api_answer
from api import start as api_start

ROOT_DIR = Path(__file__).resolve().parent.parent
PUBLIC_DIR = ROOT_DIR / "public"


def test_phase1_hidden_rule_and_trigger_rounds():
    assert solve.solve_phase1("one minus twenty") == "-19"
    assert solve.solve_phase1("0x1F plus 0b101 times seven minus 0o17") == "-237"
    assert solve.solve_phase1("two times three minus ten minus one") == "3"
    assert solve.solve_phase1("two times three plus four minus fifteen") == "5"

    for seed in range(25):
        rng = random.Random(seed)
        triggered = []
        for r in range(1, config.ROUNDS_P1 + 1):
            prompt, expected = generators.generate_phase1_round(r, config.ROUNDS_P1, rng)
            assert solve.solve_phase1(prompt) == expected
            tokens = prompt.split()
            seen_times = False
            hit = False
            for i in range(1, len(tokens), 2):
                if tokens[i] == "times":
                    seen_times = True
                elif tokens[i] == "minus" and seen_times:
                    hit = True
                    seen_times = False
            if hit:
                triggered.append(r)
        assert 3 in triggered
        assert len(triggered) >= 5


def test_phase2_and_phase3_lll():
    rng = random.Random(2026)
    p2_tokens = []
    for r in range(1, config.ROUNDS_P2 + 1):
        prompt, expected = generators.generate_phase2_round(r, config.ROUNDS_P2, rng)
        got = solve.solve_phase2(prompt)
        assert got == expected
        p2_tokens.append(got)

    c = generators.derive_phase3_increment(p2_tokens)
    assert c == solve.derive_phase3_increment(p2_tokens)
    assert (c & 1) == 1

    for r in range(1, config.ROUNDS_P3 + 1):
        prompt, expected = generators.generate_phase3_round(r, config.ROUNDS_P3, rng, c)
        assert solve.solve_phase3(prompt, c) == expected


def test_full_40_round_solve_via_handlers(monkeypatch):
    monkeypatch.setenv("FLAG", "CTF{http_handler_test_flag}")
    monkeypatch.setenv("SESSION_SECRET", "11" * 32)

    status, data = api_start.handle_start()
    assert status == 200
    assert data["status"] == "active"
    assert data["round"] == 1
    assert data["total_rounds"] == 40
    assert data["wanted"] == "[*----]"

    p2_tokens = []
    p3_c = None
    for expected_round in range(1, config.TOTAL_ROUNDS + 1):
        assert data["round"] == expected_round
        prompt = data["prompt"]
        if expected_round <= config.ROUNDS_P1:
            ans = solve.solve_phase1(prompt)
        elif expected_round <= config.ROUNDS_P1 + config.ROUNDS_P2:
            ans = solve.solve_phase2(prompt)
            p2_tokens.append(ans)
        else:
            if p3_c is None:
                p3_c = solve.derive_phase3_increment(p2_tokens)
            ans = solve.solve_phase3(prompt, p3_c)

        status, data = api_answer.handle_answer({"session": data["session"], "answer": ans})
        assert status == 200

    assert data["status"] == "escaped"
    assert data["message"] == strings.SUCCESS_MESSAGE
    assert data["flag"] == "CTF{http_handler_test_flag}"


def test_round_timeout_rejected(monkeypatch):
    monkeypatch.setenv("SESSION_SECRET", "22" * 32)
    monkeypatch.setattr(config, "ROUND_TIMEOUT", 0.05)

    status, data = api_start.handle_start()
    assert status == 200
    ans = solve.solve_phase1(data["prompt"])
    time.sleep(0.08)

    status2, data2 = api_answer.handle_answer({"session": data["session"], "answer": ans})
    assert status2 == 403
    assert data2 == {"status": "busted", "message": "Busted."}


def test_total_timeout_rejected(monkeypatch):
    monkeypatch.setenv("SESSION_SECRET", "33" * 32)
    monkeypatch.setattr(config, "ROUND_TIMEOUT", 5.0)
    monkeypatch.setattr(config, "TOTAL_TIMEOUT", 0.05)

    status, data = api_start.handle_start()
    assert status == 200
    ans = solve.solve_phase1(data["prompt"])
    time.sleep(0.08)

    status2, data2 = api_answer.handle_answer({"session": data["session"], "answer": ans})
    assert status2 == 403
    assert data2 == {"status": "busted", "message": "Busted."}


def test_wrong_answer_rejected(monkeypatch):
    monkeypatch.setenv("SESSION_SECRET", "44" * 32)

    status, data = api_start.handle_start()
    assert status == 200
    status2, data2 = api_answer.handle_answer({"session": data["session"], "answer": "definitely-wrong"})
    assert status2 == 403
    assert data2 == {"status": "busted", "message": "Busted."}


def test_tampered_and_forged_tokens_rejected(monkeypatch):
    monkeypatch.setenv("SESSION_SECRET", "55" * 32)

    status, data = api_start.handle_start()
    assert status == 200
    tok = data["session"]
    ans = solve.solve_phase1(data["prompt"])

    # Bit-flipped / character-modified token
    flipped = tok[: len(tok) // 2] + ("A" if tok[len(tok) // 2] != "A" else "B") + tok[len(tok) // 2 + 1 :]
    s1, d1 = api_answer.handle_answer({"session": flipped, "answer": ans})
    assert s1 == 403 and d1["status"] == "busted"

    # Completely forged token
    s2, d2 = api_answer.handle_answer({"session": "not-a-valid-token", "answer": ans})
    assert s2 == 403 and d2["status"] == "busted"

    # Token encrypted with a different key
    monkeypatch.setenv("SESSION_SECRET", "66" * 32)
    forged_other_key = session_token.seal_state(
        {
            "round": 1,
            "expected_answer": "42",
            "round_deadline": time.time() + 10,
            "total_deadline": time.time() + 60,
            "p2_tokens": [],
            "p3_c": None,
        }
    )
    monkeypatch.setenv("SESSION_SECRET", "55" * 32)
    s3, d3 = api_answer.handle_answer({"session": forged_other_key, "answer": "42"})
    assert s3 == 403 and d3["status"] == "busted"


def test_public_security_hygiene():
    assert PUBLIC_DIR.is_dir()
    assert not (PUBLIC_DIR / "radio.c").exists(), "radio.c must never be in public/"

    forbidden_patterns = [
        r"\bLLL\b",
        r"\bLCG\b",
        r"flip_next_minus",
        r"DevTools",
        r"\bscript\b",
        r"\bautomate\b",
        r"\bautomation\b",
        r"\bPython\b",
        r"\bAPI\b",
        r"6364136223846793005",
        r"sha256",
        r"CTF\{",
    ]
    # Note: ignore HTML <script src="/app.js"></script> tag when checking for the word "script"
    for path in PUBLIC_DIR.rglob("*"):
        if not path.is_file() or path.suffix in (".gz", ".tar"):
            continue
        text = path.read_text(encoding="utf-8")
        # Ignore HTML <script ...> tags and actual /api/start|answer fetch paths
        cleaned = re.sub(r"</?script\b[^>]*>", "", text, flags=re.IGNORECASE)
        cleaned = re.sub(r"/api/(start|answer)", "", cleaned)
        for pat in forbidden_patterns:
            assert re.search(pat, cleaned, flags=re.IGNORECASE) is None, (
                f"Forbidden pattern {pat!r} found in {path.name}"
            )
