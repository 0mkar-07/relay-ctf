"""Reference solver for the Relay CTF challenge."""

import argparse
import asyncio
import base64
import codecs
import re
import time
import zlib
from typing import List, Optional, Tuple

import config
import strings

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
    """Evaluate a Phase 1 mixed-notation left-to-right expression."""
    tokens = prompt.strip().split()
    acc = parse_number(tokens[0])
    i = 1
    while i < len(tokens):
        op = tokens[i]
        rhs = parse_number(tokens[i + 1])
        if op == "plus":
            acc += rhs
        elif op == "minus":
            acc -= rhs
        elif op == "times":
            acc *= rhs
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


def solve_phase3(
    prompt: str,
    a: int = config.LCG_A,
    c: int = config.LCG_C,
    mod: int = config.LCG_MOD,
    shift: int = config.LCG_OUT_SHIFT,
) -> str:
    """Recover the 32-bit LCG state by brute-forcing the unknown 16 low bits."""
    m = re.match(r"^outputs:\s*([\d\s]+?)\s*->\s*next\s+(\d+):$", prompt.strip())
    if not m:
        raise ValueError(f"Unexpected Phase 3 prompt: {prompt!r}")
    outputs = [int(x) for x in m.group(1).split()]
    predict_count = int(m.group(2))

    first_hi = outputs[0] << shift
    out1 = outputs[1]
    rest = outputs[2:]
    mask = mod - 1
    found_state: Optional[int] = None

    for low in range(1 << shift):
        s1 = first_hi | low
        s2 = (a * s1 + c) & mask
        if (s2 >> shift) != out1:
            continue
        cur = s2
        ok = True
        for expected_out in rest:
            cur = (a * cur + c) & mask
            if (cur >> shift) != expected_out:
                ok = False
                break
        if ok:
            found_state = cur
            break

    if found_state is None:
        raise ValueError("Failed to recover LCG state")

    preds: List[str] = []
    cur = found_state
    for _ in range(predict_count):
        cur = (a * cur + c) & mask
        preds.append(str(cur >> shift))
    return " ".join(preds)


async def solve_connection(
    host: str,
    port: int,
    sleep_on_round: Optional[Tuple[int, float]] = None,
    guess_phase3: bool = False,
    timeout: float = 15.0,
    p3_executor=None,
) -> Tuple[bool, str, float]:
    """Connect to Relay, solve all 40 rounds, and return (success, response_line, elapsed_s)."""
    start = time.monotonic()
    loop = asyncio.get_running_loop()
    reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
    try:
        while True:
            chunk = await asyncio.wait_for(reader.readuntil(b"\n> "), timeout=timeout)
            text = chunk.decode("utf-8", errors="replace")
            # Extract the last "[round N/M] ..." line
            round_match = None
            for line in text.splitlines():
                m = re.search(r"\[round\s+(\d+)/(\d+)\]\s+(.+)$", line.strip())
                if m:
                    round_match = m
            if not round_match:
                raise ValueError(f"Could not parse round prompt from: {text!r}")

            round_num = int(round_match.group(1))
            total_rounds = int(round_match.group(2))
            prompt = round_match.group(3)

            if sleep_on_round and round_num == sleep_on_round[0]:
                await asyncio.sleep(sleep_on_round[1])

            if round_num <= config.ROUNDS_P1:
                ans = solve_phase1(prompt)
            elif round_num <= config.ROUNDS_P1 + config.ROUNDS_P2:
                ans = solve_phase2(prompt)
            elif guess_phase3:
                ans = "0 0 0"
            elif p3_executor is not None:
                ans = await loop.run_in_executor(p3_executor, solve_phase3, prompt)
            else:
                ans = solve_phase3(prompt)

            writer.write(f"{ans}\n".encode("ascii"))
            await writer.drain()

            if round_num == total_rounds:
                raw_tail = await asyncio.wait_for(reader.read(), timeout=timeout)
                lines = [ln.strip() for ln in raw_tail.decode("utf-8", errors="replace").splitlines() if ln.strip()]
                elapsed = time.monotonic() - start
                if not lines or lines[-1] == strings.FAIL_MESSAGE:
                    return False, lines[-1] if lines else "disconnected", elapsed
                return True, lines[-1], elapsed
    except asyncio.IncompleteReadError as exc:
        partial = exc.partial.decode("utf-8", errors="replace").strip()
        elapsed = time.monotonic() - start
        return False, partial or "disconnected", elapsed
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass


def main() -> None:
    parser = argparse.ArgumentParser(description="Reference solver for Relay CTF challenge")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=config.PORT)
    parser.add_argument("--sleep-round", type=int, default=None, help="Round number to sleep on (timeout test)")
    parser.add_argument("--sleep-secs", type=float, default=6.0, help="Seconds to sleep")
    parser.add_argument("--guess-p3", action="store_true", help="Send dummy guesses in Phase 3")
    args = parser.parse_args()

    sleep_cfg = (args.sleep_round, args.sleep_secs) if args.sleep_round else None
    ok, msg, elapsed = asyncio.run(
        solve_connection(args.host, args.port, sleep_on_round=sleep_cfg, guess_phase3=args.guess_p3)
    )
    print(f"success={ok} elapsed={elapsed:.3f}s output={msg}")
    if not ok:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
