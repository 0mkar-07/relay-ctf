"""Configuration for the Relay CTF challenge, loaded from environment variables."""

import os


def _env_int(name: str, default: int) -> int:
    val = os.environ.get(name)
    return int(val) if val is not None and val != "" else default


def _env_float(name: str, default: float) -> float:
    val = os.environ.get(name)
    return float(val) if val is not None and val != "" else default


def _env_bool(name: str, default: bool) -> bool:
    val = os.environ.get(name)
    if val is None or val == "":
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


FLAG: str = os.environ.get("FLAG", "CTF{placeholder}")

ROUNDS_P1: int = _env_int("ROUNDS_P1", 15)
ROUNDS_P2: int = _env_int("ROUNDS_P2", 15)
ROUNDS_P3: int = _env_int("ROUNDS_P3", 10)
TOTAL_ROUNDS: int = ROUNDS_P1 + ROUNDS_P2 + ROUNDS_P3

ROUND_TIMEOUT: float = _env_float("ROUND_TIMEOUT", 5.0)
CONNECTION_TIMEOUT: float = _env_float("CONNECTION_TIMEOUT", 60.0)

MAX_CONNECTIONS_GLOBAL: int = _env_int("MAX_CONNECTIONS_GLOBAL", 1500)
MAX_CONCURRENT_PER_IP: int = _env_int("MAX_CONCURRENT_PER_IP", 60)
STRICT_PER_IP: bool = _env_bool("STRICT_PER_IP", False)

HOST: str = os.environ.get("HOST", "0.0.0.0")
PORT: int = _env_int("PORT", 1337)

BANNER_NAMES_LCG: bool = _env_bool("BANNER_NAMES_LCG", True)
STAR_STYLE: str = os.environ.get("STAR_STYLE", "ascii").strip().lower()
if STAR_STYLE not in ("ascii", "unicode"):
    STAR_STYLE = "ascii"

# Phase 3 LCG parameters (Numerical Recipes 32-bit LCG, full 2^32 period)
LCG_A: int = _env_int("LCG_A", 1664525)
LCG_C: int = _env_int("LCG_C", 1013904223)
LCG_MOD: int = 1 << 32
LCG_OUT_SHIFT: int = 16
P3_SHOWN_OUTPUTS: int = _env_int("P3_SHOWN_OUTPUTS", 6)
P3_PREDICT_OUTPUTS: int = _env_int("P3_PREDICT_OUTPUTS", 3)
