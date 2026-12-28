"""Pure, seedable round generators for the Relay CTF challenge."""

import base64
import codecs
import hashlib
import random
import string
import zlib
from typing import Sequence, Tuple

import config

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
INT_TO_WORD = {v: k for k, v in WORD_TO_INT.items()}

TOKEN_ALPHABET = string.ascii_letters + string.digits
OP_NAMES = ("plus", "minus", "times")


def parse_operand(token: str) -> int:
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


def eval_phase1_expr(prompt: str) -> int:
    """Evaluate a Phase 1 expression left-to-right with the hidden rule.

    After a 'times' operator, the next 'minus' in the same expression is
    reversed (result = rhs - acc), then evaluation returns to normal.
    """
    tokens = prompt.strip().split()
    acc = parse_operand(tokens[0])
    flip_next_minus = False
    i = 1
    while i < len(tokens):
        op = tokens[i]
        rhs = parse_operand(tokens[i + 1])
        if op == "plus":
            acc = acc + rhs
        elif op == "minus":
            if flip_next_minus:
                acc = rhs - acc
                flip_next_minus = False
            else:
                acc = acc - rhs
        elif op == "times":
            acc = acc * rhs
            flip_next_minus = True
        else:
            raise ValueError(f"Unknown operator: {op}")
        i += 2
    return acc


def _format_operand(rng: random.Random, fmt: str) -> Tuple[str, int]:
    """Format a random integer in the requested notation."""
    if fmt == "word":
        val = rng.randint(0, 20)
        return INT_TO_WORD[val], val
    val = rng.randint(1, 120)
    if fmt == "hex":
        return hex(val), val
    if fmt == "bin":
        return bin(val), val
    if fmt == "oct":
        return oct(val), val
    return str(val), val


def generate_phase1_round(round_in_phase: int, total_in_phase: int, rng: random.Random) -> Tuple[str, str]:
    """Generate a Phase 1 mixed-notation left-to-right arithmetic round.

    Args:
        round_in_phase: 1-based index within Phase 1 (1..ROUNDS_P1).
        total_in_phase: Total rounds in Phase 1.
        rng: Seeded random.Random instance.

    Returns:
        (prompt, expected_answer_str)
    """
    if total_in_phase <= 1:
        operand_count = 2
    else:
        operand_count = 2 + (round_in_phase - 1) * 6 // (total_in_phase - 1)

    force_trigger = total_in_phase >= 3 and round_in_phase >= 3 and round_in_phase % 3 == 0
    if force_trigger and operand_count < 3:
        operand_count = 3

    formats = ["hex", "bin", "oct", "dec", "word"]

    # Ensure mixed notation whenever possible by picking distinct formats first
    chosen_formats = [rng.choice(formats) for _ in range(operand_count)]
    if operand_count >= 2 and len(set(chosen_formats)) == 1:
        other = rng.choice([f for f in formats if f != chosen_formats[0]])
        chosen_formats[rng.randrange(operand_count)] = other

    num_ops = operand_count - 1
    ops = [rng.choice(OP_NAMES) for _ in range(num_ops)]
    if force_trigger and num_ops >= 2:
        times_idx = rng.randrange(0, num_ops - 1)
        minus_idx = rng.randrange(times_idx + 1, num_ops)
        ops[times_idx] = "times"
        ops[minus_idx] = "minus"

    tokens: list[str] = []
    first_str, _ = _format_operand(rng, chosen_formats[0])
    tokens.append(first_str)

    for i in range(1, operand_count):
        val_str, _ = _format_operand(rng, chosen_formats[i])
        tokens.append(ops[i - 1])
        tokens.append(val_str)

    prompt = " ".join(tokens)
    return prompt, str(eval_phase1_expr(prompt))


def _apply_layer(data: str, layer: str) -> str:
    """Apply a single encoding/transform layer to an ASCII string."""
    if layer == "base64":
        return base64.b64encode(data.encode("ascii")).decode("ascii")
    if layer == "hex":
        return data.encode("ascii").hex()
    if layer == "rot13":
        return codecs.encode(data, "rot_13")
    if layer == "zlib+base64":
        compressed = zlib.compress(data.encode("ascii"))
        return base64.b64encode(compressed).decode("ascii")
    if layer == "reverse":
        return data[::-1]
    raise ValueError(f"Unknown layer: {layer}")


LAYER_NAMES = ["base64", "hex", "rot13", "zlib+base64", "reverse"]


def generate_phase2_round(round_in_phase: int, total_in_phase: int, rng: random.Random) -> Tuple[str, str]:
    """Generate a Phase 2 layered-decoding round.

    Args:
        round_in_phase: 1-based index within Phase 2 (1..ROUNDS_P2).
        total_in_phase: Total rounds in Phase 2.
        rng: Seeded random.Random instance.

    Returns:
        (prompt, expected_answer_str)
    """
    if total_in_phase <= 1:
        layer_count = 3
    else:
        layer_count = 3 + (round_in_phase - 1) * 3 // (total_in_phase - 1)

    token = "".join(rng.choice(TOKEN_ALPHABET) for _ in range(12))

    # Avoid consecutive self-canceling layers (rot13+rot13, reverse+reverse)
    layers: list[str] = []
    for _ in range(layer_count):
        choices = LAYER_NAMES
        if layers and layers[-1] in ("rot13", "reverse"):
            choices = [l for l in LAYER_NAMES if l != layers[-1]]
        layers.append(rng.choice(choices))

    payload = token
    for layer in layers:
        payload = _apply_layer(payload, layer)

    prompt = f"layers: {','.join(layers)} payload: {payload}"
    return prompt, token


def derive_phase3_increment(p2_tokens: Sequence[str]) -> int:
    """Derive the per-connection odd 64-bit LCG increment from Phase 2 tokens."""
    joined = "".join(p2_tokens).encode("ascii")
    digest = hashlib.sha256(joined).digest()
    return int.from_bytes(digest[:8], "big") | 1


def lcg_next(state: int, a: int = config.LCG_A, c: int = 1, mod: int = config.LCG_MOD) -> int:
    """Advance the 64-bit LCG state by one step."""
    return (a * state + c) % mod


def generate_phase3_round(
    round_in_phase: int,
    total_in_phase: int,
    rng: random.Random,
    c: int,
) -> Tuple[str, str]:
    """Generate a Phase 3 truncated 64-bit LCG round with a fresh random state.

    Args:
        round_in_phase: 1-based index within Phase 3 (1..ROUNDS_P3).
        total_in_phase: Total rounds in Phase 3.
        rng: Seeded random.Random instance.
        c: Per-connection odd 64-bit increment derived from Phase 2 tokens.

    Returns:
        (prompt, expected_answer_str)
    """
    _ = (round_in_phase, total_in_phase)
    state = rng.randrange(0, config.LCG_MOD)

    shown: list[int] = []
    for _ in range(config.P3_SHOWN_OUTPUTS):
        state = lcg_next(state, c=c)
        shown.append(state >> config.LCG_OUT_SHIFT)

    expected: list[int] = []
    for _ in range(config.P3_PREDICT_OUTPUTS):
        state = lcg_next(state, c=c)
        expected.append(state >> config.LCG_OUT_SHIFT)

    shown_str = " ".join(str(x) for x in shown)
    expected_str = " ".join(str(x) for x in expected)
    prompt = f"outputs: {shown_str} -> next {config.P3_PREDICT_OUTPUTS}:"
    return prompt, expected_str
