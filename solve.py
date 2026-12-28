"""Standalone HTTP reference solver for the Relay v2 CTF challenge (pure Python stdlib)."""

import argparse
import base64
import codecs
import hashlib
import json
import re
import time
import urllib.error
import urllib.request
import zlib
from typing import List, Optional, Sequence, Tuple

ROUNDS_P1 = 15
ROUNDS_P2 = 15
ROUNDS_P3 = 10
TOTAL_ROUNDS = ROUNDS_P1 + ROUNDS_P2 + ROUNDS_P3

LCG_A = 6364136223846793005
LCG_MOD = 1 << 64
LCG_OUT_SHIFT = 48

WORD_TO_INT = {
    "zero": 0,
    "one": 1,
    "two": 2,
    "three": 3,
    "four": 4,
    "five": 5,
    "six": 6,
    "seven": 7,
    "eight": 8,
    "nine": 9,
    "ten": 10,
    "eleven": 11,
    "twelve": 12,
    "thirteen": 13,
    "fourteen": 14,
    "fifteen": 15,
    "sixteen": 16,
    "seventeen": 17,
    "eighteen": 18,
    "nineteen": 19,
    "twenty": 20,
}


def parse_number(token: str) -> int:
    """Parse hex, binary, octal, decimal, or English word (zero..twenty)."""
    t = token.strip().lower()
    if t in WORD_TO_INT:
        return WORD_TO_INT[t]
    if t.startswith("0x"):
        return int(t, 16)
    if t.startswith("0b"):
        return int(t, 2)
    if t.startswith("0o"):
        return int(t, 8)
    return int(t, 10)


def solve_phase1(prompt: str) -> str:
    """Evaluate a Phase 1 expression left-to-right with the hidden rule.

    After a 'times' operator, the next 'minus' in the same expression is
    reversed (result = rhs - acc), then evaluation returns to normal.
    """
    tokens = prompt.strip().split()
    acc = parse_number(tokens[0])
    flip_next_minus = False
    i = 1
    while i < len(tokens):
        op = tokens[i]
        rhs = parse_number(tokens[i + 1])
        if op == "plus":
            acc += rhs
        elif op == "minus":
            if flip_next_minus:
                acc = rhs - acc
                flip_next_minus = False
            else:
                acc -= rhs
        elif op == "times":
            acc *= rhs
            flip_next_minus = True
        else:
            raise ValueError(f"Unknown operator: {op}")
        i += 2
    return str(acc)


def undo_layer(data: str, layer: str) -> str:
    """Undo a single Phase 2 encoding/transform layer."""
    if layer == "base64":
        return base64.b64decode(data.encode("ascii")).decode("ascii")
    if layer == "hex":
        return bytes.fromhex(data).decode("ascii")
    if layer == "rot13":
        return codecs.decode(data, "rot_13")
    if layer == "zlib+base64":
        raw = base64.b64decode(data.encode("ascii"))
        return zlib.decompress(raw).decode("ascii")
    if layer == "reverse":
        return data[::-1]
    raise ValueError(f"Unknown layer: {layer}")


def solve_phase2(prompt: str) -> str:
    """Decode a Phase 2 layered payload."""
    m = re.match(r"^layers:\s*(.+?)\s+payload:\s*(.+)$", prompt.strip())
    if not m:
        raise ValueError(f"Unexpected Phase 2 prompt: {prompt!r}")
    layers = [l.strip() for l in m.group(1).split(",") if l.strip()]
    data = m.group(2).strip()
    for layer in reversed(layers):
        data = undo_layer(data, layer)
    return data


def derive_phase3_increment(p2_tokens: Sequence[str]) -> int:
    """Derive the per-connection odd 64-bit LCG increment from Phase 2 tokens."""
    digest = hashlib.sha256("".join(p2_tokens).encode("ascii")).digest()
    return int.from_bytes(digest[:8], "big") | 1


def _dot(u: List[int], v: List[int]) -> int:
    return sum(a * b for a, b in zip(u, v))


def _round_div(num: int, den: int) -> int:
    """Round num/den to the nearest integer (exact integer arithmetic)."""
    if den < 0:
        num = -num
        den = -den
    if num >= 0:
        return (2 * num + den) // (2 * den)
    return -((2 * (-num) + den) // (2 * den))


def lll_reduce(basis: List[List[int]], delta_num: int = 99, delta_den: int = 100) -> List[List[int]]:
    """Pure-Python exact-integer LLL lattice basis reduction (Cohen Algorithm 2.6.3)."""
    n = len(basis)
    b = [row[:] for row in basis]
    m = len(b[0])

    d = [1] * (n + 1)
    lam = [[0] * n for _ in range(n)]

    def compute_gs(start_k: int = 0) -> None:
        for k in range(start_k, n):
            for j in range(k + 1):
                u = _dot(b[k], b[j])
                for i in range(j):
                    u = (d[i + 1] * u - lam[k][i] * lam[j][i]) // d[i]
                if j < k:
                    lam[k][j] = u
                else:
                    d[k + 1] = u

    def reduce_row(k: int, l: int) -> None:
        if 2 * abs(lam[k][l]) <= d[l + 1]:
            return
        q = _round_div(lam[k][l], d[l + 1])
        bk = b[k]
        bl = b[l]
        for i in range(m):
            bk[i] -= q * bl[i]
        lam[k][l] -= q * d[l + 1]
        for i in range(l):
            lam[k][i] -= q * lam[l][i]

    compute_gs(0)
    k = 1
    while k < n:
        reduce_row(k, k - 1)
        lhs = delta_num * d[k] * d[k]
        rhs = delta_den * (d[k + 1] * d[k - 1] + lam[k][k - 1] * lam[k][k - 1])
        if lhs > rhs:
            b[k], b[k - 1] = b[k - 1], b[k]
            if k >= 2:
                lam[k][: k - 1], lam[k - 1][: k - 1] = lam[k - 1][: k - 1], lam[k][: k - 1]
            mu = lam[k][k - 1]
            B = (d[k + 1] * d[k - 1] + mu * mu) // d[k]
            for i in range(k + 1, n):
                t = lam[i][k]
                lam[i][k] = (d[k + 1] * lam[i][k - 1] - mu * t) // d[k]
                lam[i][k - 1] = (mu * lam[i][k - 1] + d[k - 1] * t) // d[k]
            d[k] = B
            k = max(1, k - 1)
        else:
            for l in range(k - 2, -1, -1):
                reduce_row(k, l)
            k += 1

    return b


def _verify_state(s0: int, outputs: List[int], a: int, c: int, mod: int, shift: int) -> Optional[int]:
    """Verify s0 produces all outputs; return the state after the last output if valid."""
    mask = mod - 1
    cur = s0 & mask
    if (cur >> shift) != outputs[0]:
        return None
    for expected in outputs[1:]:
        cur = (a * cur + c) & mask
        if (cur >> shift) != expected:
            return None
    return cur


def recover_lcg_state_lll(
    outputs: List[int],
    a: int = LCG_A,
    c: int = 1,
    mod: int = LCG_MOD,
    shift: int = LCG_OUT_SHIFT,
) -> int:
    """Recover the hidden state after outputs[-1] using an LLL lattice attack."""
    n = len(outputs)
    K = 1 << shift
    H = K >> 1
    mask = mod - 1

    a_pows = [1] * n
    c_offs = [0] * n
    for i in range(1, n):
        a_pows[i] = (a_pows[i - 1] * a) & mask
        c_offs[i] = (a * c_offs[i - 1] + c) & mask

    base0 = outputs[0] * K + H
    neg_u = [0] * n
    for i in range(1, n):
        u_i = (outputs[i] * K + H - a_pows[i] * base0 - c_offs[i]) & mask
        neg_u[i] = (-u_i) & mask

    dim = n + 1
    basis = [[0] * dim for _ in range(dim)]
    for j in range(n):
        basis[0][j] = a_pows[j]
    for i in range(1, n):
        basis[i][i] = mod
    for j in range(1, n):
        basis[n][j] = neg_u[j]
    basis[n][n] = H

    reduced = lll_reduce(basis)

    for row in reduced:
        w = row[n]
        if w == H or w == -H:
            delta0 = row[0] if w == H else -row[0]
            s0 = (base0 + delta0) & mask
            last_state = _verify_state(s0, outputs, a, c, mod, shift)
            if last_state is not None:
                return last_state

    for row in reduced:
        w = row[n]
        if w != 0 and H % abs(w) == 0:
            scale = H // w
            s0 = (base0 + row[0] * scale) & mask
            last_state = _verify_state(s0, outputs, a, c, mod, shift)
            if last_state is not None:
                return last_state

    raise ValueError(f"LLL failed to recover LCG state for outputs={outputs}")


def solve_phase3(
    prompt: str,
    c: int,
    a: int = LCG_A,
    mod: int = LCG_MOD,
    shift: int = LCG_OUT_SHIFT,
) -> str:
    """Recover the 64-bit LCG state via LLL and predict the requested next outputs."""
    m = re.match(r"^outputs:\s*([\d\s]+?)\s*->\s*next\s+(\d+):$", prompt.strip())
    if not m:
        raise ValueError(f"Unexpected Phase 3 prompt: {prompt!r}")
    outputs = [int(x) for x in m.group(1).split()]
    predict_count = int(m.group(2))

    last_state = recover_lcg_state_lll(outputs, a=a, c=c, mod=mod, shift=shift)
    mask = mod - 1
    preds: List[str] = []
    cur = last_state
    for _ in range(predict_count):
        cur = (a * cur + c) & mask
        preds.append(str(cur >> shift))
    return " ".join(preds)


def _post_json(url: str, payload: dict, timeout: float = 15.0) -> Tuple[int, dict]:
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            return exc.code, json.loads(raw)
        except Exception:
            return exc.code, {"status": "busted", "message": raw.strip() or "Busted."}


def _flip_token_char(token: str) -> str:
    """Flip one character inside a base64url session token for tamper testing."""
    idx = len(token) // 2
    replacement = "A" if token[idx] != "A" else "B"
    return token[:idx] + replacement + token[idx + 1 :]


def solve_http(
    base_url: str,
    sleep_on_round: Optional[Tuple[int, float]] = None,
    guess_phase3: bool = False,
    tamper_token: bool = False,
    timeout: float = 15.0,
    verbose: bool = False,
) -> Tuple[bool, str, float]:
    """Solve all 40 rounds over HTTP and return (success, flag_or_message, elapsed_s)."""
    base = base_url.rstrip("/")
    start = time.monotonic()

    if verbose:
        print(f"[*] Connecting to {base} ...", flush=True)

    status, data = _post_json(f"{base}/api/start", {}, timeout=timeout)
    if status != 200 or data.get("status") != "active":
        msg = data.get("message", "Busted.")
        if verbose:
            print(f"[!] Failed to start: {msg}", flush=True)
        return False, msg, time.monotonic() - start

    p2_tokens: List[str] = []
    p3_c: Optional[int] = None

    while True:
        round_num = int(data["round"])
        total_rounds = int(data.get("total_rounds", TOTAL_ROUNDS))
        phase_name = data.get("phase", "")
        prompt = data["prompt"]
        session = data["session"]

        if sleep_on_round and round_num == sleep_on_round[0]:
            if verbose:
                print(f"[*] Sleeping {sleep_on_round[1]:.1f}s on round {round_num} ...", flush=True)
            time.sleep(sleep_on_round[1])

        r_t0 = time.perf_counter()
        if round_num <= ROUNDS_P1:
            ans = solve_phase1(prompt)
        elif round_num <= ROUNDS_P1 + ROUNDS_P2:
            ans = solve_phase2(prompt)
            p2_tokens.append(ans)
        elif guess_phase3:
            ans = "0 0 0"
        else:
            if p3_c is None:
                p3_c = derive_phase3_increment(p2_tokens)
                if verbose:
                    print(f"[*] Derived Phase 3 increment c = {p3_c}", flush=True)
            ans = solve_phase3(prompt, p3_c)
        solve_ms = (time.perf_counter() - r_t0) * 1000.0

        if tamper_token:
            session = _flip_token_char(session)
            if verbose:
                print(f"[*] Tampering session token on round {round_num}", flush=True)

        status, data = _post_json(
            f"{base}/api/answer",
            {"session": session, "answer": ans},
            timeout=timeout,
        )
        elapsed = time.monotonic() - start

        if data.get("status") == "escaped" and status == 200:
            if verbose:
                print(
                    f"[+] Round {round_num:>2}/{total_rounds} [{phase_name}] "
                    f"solved in {solve_ms:.1f}ms -> ESCAPED ({elapsed:.2f}s total)",
                    flush=True,
                )
            return True, data.get("flag", ""), elapsed
        if status != 200 or data.get("status") != "active":
            msg = data.get("message", "Busted.")
            if verbose:
                print(
                    f"[!] Round {round_num:>2}/{total_rounds} [{phase_name}] "
                    f"-> {msg} ({elapsed:.2f}s total)",
                    flush=True,
                )
            return False, msg, elapsed

        if verbose:
            print(
                f"[+] Round {round_num:>2}/{total_rounds} [{phase_name}] "
                f"ans={ans} ({solve_ms:.1f}ms, {elapsed:.2f}s elapsed)",
                flush=True,
            )


def main() -> None:
    parser = argparse.ArgumentParser(description="Standalone HTTP solver for Relay v2 CTF challenge")
    parser.add_argument("--url", default="http://127.0.0.1:8000", help="Base URL of the Relay web app")
    parser.add_argument("--sleep-round", type=int, default=None, help="Round number to sleep on (timeout test)")
    parser.add_argument("--sleep-secs", type=float, default=6.0, help="Seconds to sleep")
    parser.add_argument("--guess-p3", action="store_true", help="Send dummy guesses in Phase 3")
    parser.add_argument("--tamper-token", action="store_true", help="Corrupt the session token before submitting")
    parser.add_argument("--quiet", action="store_true", help="Suppress per-round progress output")
    args = parser.parse_args()

    sleep_cfg = (args.sleep_round, args.sleep_secs) if args.sleep_round else None
    ok, msg, elapsed = solve_http(
        args.url,
        sleep_on_round=sleep_cfg,
        guess_phase3=args.guess_p3,
        tamper_token=args.tamper_token,
        verbose=not args.quiet,
    )
    print(f"success={ok} elapsed={elapsed:.3f}s output={msg}")
    if not ok:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
