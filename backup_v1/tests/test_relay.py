"""Unit and property tests for Relay generators and reference solver."""

import random
import re

import config
import generators
import solve
import strings


def test_phase1_operand_growth_and_solve():
    rng = random.Random(42)
    counts = []
    for r in range(1, config.ROUNDS_P1 + 1):
        prompt, expected = generators.generate_phase1_round(r, config.ROUNDS_P1, rng)
        tokens = prompt.split()
        operand_count = (len(tokens) + 1) // 2
        counts.append(operand_count)
        assert solve.solve_phase1(prompt) == expected

    assert counts[0] == 2
    assert counts[-1] == 8
    assert counts == sorted(counts)


def test_phase1_left_to_right_example():
    # 0x1F (31) plus 0b101 (5) = 36; times seven (7) = 252; minus 0o17 (15) = 237
    assert solve.solve_phase1("0x1F plus 0b101 times seven minus 0o17") == "237"
    # Negative result
    assert solve.solve_phase1("one minus twenty") == "-19"


def test_phase2_layer_growth_and_solve():
    rng = random.Random(123)
    layer_counts = []
    for r in range(1, config.ROUNDS_P2 + 1):
        prompt, expected = generators.generate_phase2_round(r, config.ROUNDS_P2, rng)
        assert len(expected) == 12
        m = re.match(r"^layers:\s*(.+?)\s+payload:\s*(.+)$", prompt)
        assert m is not None
        layers = m.group(1).split(",")
        layer_counts.append(len(layers))
        assert all(layer in generators.LAYER_NAMES for layer in layers)
        assert solve.solve_phase2(prompt) == expected

    assert layer_counts[0] == 3
    assert layer_counts[-1] == 6
    assert layer_counts == sorted(layer_counts)


def test_phase2_individual_layers():
    token = "AbCdEf123456"
    for layer in generators.LAYER_NAMES:
        encoded = generators._apply_layer(token, layer)
        decoded = solve.undo_layer(encoded, layer)
        assert decoded == token


def test_phase3_generator_and_solver():
    rng = random.Random(999)
    for r in range(1, config.ROUNDS_P3 + 1):
        prompt, expected = generators.generate_phase3_round(r, config.ROUNDS_P3, rng)
        assert solve.solve_phase3(prompt) == expected


def test_phase3_lcg_uniqueness_over_many_states():
    """Verify that P3_SHOWN_OUTPUTS (6) uniquely determines the state over 500 random states."""
    rng = random.Random(2026)
    trials = 500
    failures = 0
    a = config.LCG_A
    c = config.LCG_C
    mask = config.LCG_MOD - 1
    shift = config.LCG_OUT_SHIFT

    for _ in range(trials):
        cur = rng.randrange(0, config.LCG_MOD)
        outputs = []
        for _ in range(config.P3_SHOWN_OUTPUTS):
            cur = (a * cur + c) & mask
            outputs.append(cur >> shift)

        # Count how many 16-bit low halves for state_1 match outputs[1:]
        first_hi = outputs[0] << shift
        out1, out2 = outputs[1], outputs[2]
        rest = outputs[3:]
        matches = 0
        for low in range(1 << shift):
            s1 = first_hi | low
            s2 = (a * s1 + c) & mask
            if (s2 >> shift) != out1:
                continue
            s3 = (a * s2 + c) & mask
            if (s3 >> shift) != out2:
                continue
            c_cur = s3
            ok = True
            for out in rest:
                c_cur = (a * c_cur + c) & mask
                if (c_cur >> shift) != out:
                    ok = False
                    break
            if ok:
                matches += 1
                if matches > 1:
                    break
        if matches != 1:
            failures += 1

    failure_rate = failures / trials
    assert failures == 0, f"Non-unique LCG recovery in {failures}/{trials} trials ({failure_rate:.4%})"


def test_wanted_stars_and_labels():
    expected_ascii = {
        1: "[*----]",
        8: "[*----]",
        9: "[**---]",
        16: "[**---]",
        17: "[***--]",
        24: "[***--]",
        25: "[****-]",
        32: "[****-]",
        33: "[*****]",
        40: "[*****]",
    }
    for rnd, marker in expected_ascii.items():
        assert strings.wanted_stars(rnd, style="ascii") == marker

    assert strings.wanted_stars(1, style="unicode") == "[★☆☆☆☆]"
    assert strings.wanted_stars(33, style="unicode") == "[★★★★★]"

    line = strings.format_round_prompt(17, 40, 2, "layers: hex payload: 61")
    assert "[Burner intercept]" in line
    assert "[round 17/40] layers: hex payload: 61" in line

    banner = strings.build_banner()
    for label in ("The take", "Burner intercept", "Dispatch codes"):
        assert label in banner


def test_max_concurrent_per_ip_zero_disables_limit(monkeypatch):
    import server

    srv = server.RelayServer()
    srv.active_per_ip["10.0.0.1"] = 500
    monkeypatch.setattr(config, "MAX_CONCURRENT_PER_IP", 0)
    monkeypatch.setattr(config, "STRICT_PER_IP", True)
    allowed, reason = srv._can_accept("10.0.0.1")
    assert allowed is True
    assert reason == ""

    monkeypatch.setattr(config, "MAX_CONCURRENT_PER_IP", 60)
    allowed2, reason2 = srv._can_accept("10.0.0.1")
    assert allowed2 is False
    assert "per-IP" in reason2
