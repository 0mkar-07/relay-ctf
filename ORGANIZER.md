# Relay (Medium–Hard) — Organizer Guide

This document is for **organizers only**. Do not put it in `dist/`.

## Summary of Upgrade

The challenge keeps the original 40-round, 3-phase plain-text TCP protocol, per-connection `os.urandom(32)` seeding, instant disconnect on wrong answers, timeouts (`5.0s` per round / `60s` total), connection limits, runtime-only `FLAG`, and Docker hardening. The server remains pure Python standard library.

1. **Phase 1 (Rounds 1–15) — Hidden Evaluator Rule**
   - Evaluation stays strictly left-to-right across mixed notations (`hex`, `bin`, `oct`, `dec`, English words `zero`..`twenty`).
   - **Hidden rule:** After a `times` operator, the next `minus` in the same expression is reversed (`result = rhs - acc`), then evaluation returns to normal. `plus` does not clear the flag.
   - Rounds `3, 6, 9, 12, 15` force at least 3 operands and contain a `times` followed by a `minus`, so every connection triggers the rule starting at round 3.
   - The server banner does not disclose the rule.

2. **Phase 2 (Rounds 16–30) — Layered Encoding (unchanged mechanics, now feeds Phase 3)**
   - Same 5 reversible layers (`base64`, `hex`, `rot13`, `zlib+base64`, `reverse`), 3 to 6 layers deep, producing 15 12-character tokens.

3. **Phase 3 (Rounds 31–40) — Truncated 64-bit LCG**
   - State transition:
     $$s' = (a \cdot s + c) \bmod 2^{64}, \qquad \text{output} = s \gg 48$$
   - Multiplier: `a = 6364136223846793005` (Knuth MMIX).
   - Increment: `c = int.from_bytes(SHA256("".join(p2_tokens))[:8], "big") | 1`, where `p2_tokens` are the 15 Phase 2 tokens joined in order with no separator.
   - Each Phase 3 round draws a fresh random 64-bit starting state, prints **8** consecutive 16-bit outputs, and asks for the next **3**.
   - The banner does not disclose `a`, `c`, or the derivation.

4. **Player Handout (`dist/`)**
   - `radio.c` implements the Phase 1 evaluator, the derivation of `c`, and the Phase 3 LCG step (including `a`), with an embedded SHA-256 implementation and no external dependencies.
   - It contains no `FLAG`, no server seeds, and no solver code.
   - Compiled in the `radio-builder` Docker stage as a stripped Linux x86-64 binary (`gcc -O2 -Wall -Wextra -s`).
   - Players receive only `dist/radio`, `host:port`, and `dist/challenge.md`.

---

## Intended Solution

1. **Reverse `radio`** (e.g., Ghidra / radare2 / objdump / dynamic testing):
   - In `eval_expr`, discover the `flip_next_minus` state flag: `times` sets it to `1`, the next `minus` computes `rhs - acc` and clears it to `0`.
   - In `derive_offset`, recognize SHA-256 over the concatenated arguments, taking the first 8 bytes big-endian and OR-ing with `1`.
   - In `next_state`, recover the 64-bit LCG step with multiplier `6364136223846793005` (`0x5851f42d4c957f2d`) and output `s >> 48`.

2. **Solve Phase 1 & Phase 2 in code**:
   - Evaluate Phase 1 left-to-right with the `flip_next_minus` rule.
   - Strip Phase 2 layers in reverse order and **record all 15 recovered tokens in order**.
   - Compute `c = int.from_bytes(sha256("".join(p2_tokens).encode()).digest()[:8], "big") | 1`.

3. **Break Phase 3 with an LLL lattice attack**:
   - With $M = 2^{64}$, $K = 2^{48}$, $H = K/2 = 2^{47}$, and $n = 8$ outputs $y_0, \dots, y_7$, write each state as $s_i = y_i K + H + \delta_i$ with $|\delta_i| \le H$.
   - Unroll the affine recurrence: $s_i \equiv a^i s_0 + c_i \pmod M$ where $c_0 = 0$ and $c_i = (a c_{i-1} + c) \bmod M$.
   - Thus for $i = 1, \dots, n-1$:
     $$\delta_i - a^i \delta_0 + u_i \equiv 0 \pmod M, \qquad u_i = (y_i K + H - a^i(y_0 K + H) - c_i) \bmod M.$$
   - Form the $(n+1) \times (n+1)$ row lattice with Kannan embedding weight $H$:
     - Row 0: $[1, a, a^2, \dots, a^{n-1}, 0]$
     - Rows $1..n-1$: $M \cdot e_i$
     - Row $n$: $[0, (-u_1) \bmod M, \dots, (-u_{n-1}) \bmod M, H]$
   - Run LLL reduction. The determinant is $M^{n-1} H = 2^{495}$, so $\lambda_1 \approx 2^{55}$ while the target vector $(\delta_0, \dots, \delta_{n-1}, H)$ has norm $\approx 2^{47.8}$.
   - Extract $\delta_0$ from the reduced row with last coordinate $\pm H$, compute $s_0 = (y_0 K + H + \delta_0) \bmod M$, and **verify against all 8 outputs**.
   - Advance the LCG 3 steps and send the next 3 outputs.

A complete pure-Python stdlib implementation (exact-integer Cohen LLL) is in `solve.py`. It averages ~10 ms per Phase 3 round (well under the 5.0 s per-round timeout).

---

## Building & Deploying

1. **Build the player handout binary (Linux x86-64, stripped):**
   ```bash
   docker build --target handout --output dist .
   ```
   Verify `dist/` contains only `radio` and `challenge.md` (no `radio.c`, no `.env`, no solver).

2. **Run the server:**
   ```bash
   cp .env.example .env   # set your real FLAG
   docker compose up -d --build
   ```

3. **Keep the runtime container clean:**
   The final Docker stage copies only `config.py`, `generators.py`, `strings.py`, and `server.py`. Neither `radio.c` nor the compiled `radio` binary is needed in the runtime container.
