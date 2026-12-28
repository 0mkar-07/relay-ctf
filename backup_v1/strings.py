"""Player-facing strings for the Relay (heist-themed) CTF challenge."""

import config

PHASE_LABELS = {
    1: "The take",
    2: "Burner intercept",
    3: "Dispatch codes",
}

FAIL_MESSAGE = "Busted."
SUCCESS_MESSAGE = "Clean getaway. Here's your cut:"


def wanted_stars(round_num: int, style: str | None = None) -> str:
    """Return a 5-slot wanted-level marker (1 star for 1-8 .. 5 stars for 33-40)."""
    chosen = (style or config.STAR_STYLE).lower()
    stars = min(5, max(1, (round_num - 1) // 8 + 1))
    empty = 5 - stars
    if chosen == "unicode":
        return f"[{'★' * stars}{'☆' * empty}]"
    return f"[{'*' * stars}{'-' * empty}]"


def format_round_prompt(round_num: int, total_rounds: int, phase: int, prompt: str) -> str:
    """Format a round prompt with wanted-level marker and phase label."""
    stars = wanted_stars(round_num)
    label = PHASE_LABELS[phase]
    return f"{stars} [{label}] [round {round_num}/{total_rounds}] {prompt}\n> "


def build_banner() -> str:
    """Build the heist-themed challenge banner."""
    total = config.TOTAL_ROUNDS
    p1_end = config.ROUNDS_P1
    p2_start = p1_end + 1
    p2_end = p1_end + config.ROUNDS_P2
    p3_start = p2_end + 1

    if config.BANNER_NAMES_LCG:
        p3_desc = (
            f"Phase 3 - {PHASE_LABELS[3]} (rounds {p3_start}-{total}): Police dispatch 32-bit LCG\n"
            f"  s' = ({config.LCG_A} * s + {config.LCG_C}) mod 2^32, output = s >> {config.LCG_OUT_SHIFT}.\n"
            f"  Given {config.P3_SHOWN_OUTPUTS} consecutive outputs, send the next "
            f"{config.P3_PREDICT_OUTPUTS} outputs space-separated."
        )
    else:
        p3_desc = (
            f"Phase 3 - {PHASE_LABELS[3]} (rounds {p3_start}-{total}): 32-bit stateful dispatch PRNG (upper 16 bits output).\n"
            f"  Given {config.P3_SHOWN_OUTPUTS} consecutive outputs, send the next "
            f"{config.P3_PREDICT_OUTPUTS} outputs space-separated."
        )

    lines = [
        "=== RELAY: THE HEIST ===",
        "The crew is inside the vault and the clock is ticking.",
        f"Clear all {total} comms checks across 3 phases before the perimeter locks down.",
        f"Timeouts: {config.ROUND_TIMEOUT:.1f}s per check, {config.CONNECTION_TIMEOUT:.0f}s total getaway window.",
        f"One slip or missed check -> '{FAIL_MESSAGE}' and the line goes dead.",
        "",
        f"Phase 1 - {PHASE_LABELS[1]} (rounds 1-{p1_end}): Mixed-notation loot tally (hex, bin, oct, dec, words zero..twenty).",
        "  Operators: plus, minus, times. Evaluation is STRICTLY LEFT-TO-RIGHT (no precedence).",
        f"Phase 2 - {PHASE_LABELS[2]} (rounds {p2_start}-{p2_end}): Encrypted burner traffic (base64, hex, rot13, zlib+base64, reverse).",
        "  Layers are listed in APPLY order; strip them in reverse order to recover the 12-char token.",
        p3_desc,
        "========================",
        "",
    ]
    return "\n".join(lines)
