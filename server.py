"""Asyncio TCP server for the Relay CTF challenge (standard library only)."""

import asyncio
import logging
import os
import random
import signal
import time
from collections import defaultdict
from typing import Dict

import config
import generators
import strings

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger("relay")

BANNER = strings.build_banner()


class RelayServer:
    """Manages connection limits and per-client asyncio tasks."""

    def __init__(self) -> None:
        self.active_global: int = 0
        self.active_per_ip: Dict[str, int] = defaultdict(int)

    def _can_accept(self, peer_ip: str) -> tuple[bool, str]:
        if self.active_global >= config.MAX_CONNECTIONS_GLOBAL:
            return False, "global connection limit reached"

        if config.MAX_CONCURRENT_PER_IP > 0:
            ip_count = self.active_per_ip[peer_ip]
            if ip_count >= config.MAX_CONCURRENT_PER_IP:
                near_capacity = self.active_global >= int(config.MAX_CONNECTIONS_GLOBAL * 0.9)
                if config.STRICT_PER_IP or near_capacity:
                    return False, f"per-IP limit reached for {peer_ip}"
                if ip_count == config.MAX_CONCURRENT_PER_IP:
                    logger.warning("Soft per-IP threshold (%d) exceeded by %s (global=%d)", config.MAX_CONCURRENT_PER_IP, peer_ip, self.active_global)

        return True, ""

    async def handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        peer_ip = peer[0] if isinstance(peer, tuple) and peer else "unknown"

        allowed, reason = self._can_accept(peer_ip)
        if not allowed:
            logger.warning("Rejected %s: %s", peer_ip, reason)
            try:
                writer.write(f"{strings.FAIL_MESSAGE}\n".encode("utf-8"))
                await writer.drain()
            except OSError:
                pass
            writer.close()
            return

        self.active_global += 1
        self.active_per_ip[peer_ip] += 1
        conn_start = time.monotonic()

        try:
            rng = random.Random(os.urandom(32))
            writer.write(BANNER.encode("utf-8"))
            await writer.drain()

            total = config.TOTAL_ROUNDS
            p2_tokens: list[str] = []
            p3_c: int | None = None
            for round_num in range(1, total + 1):
                if round_num <= config.ROUNDS_P1:
                    phase = 1
                    prompt, expected = generators.generate_phase1_round(round_num, config.ROUNDS_P1, rng)
                elif round_num <= config.ROUNDS_P1 + config.ROUNDS_P2:
                    phase = 2
                    p2_idx = round_num - config.ROUNDS_P1
                    prompt, expected = generators.generate_phase2_round(p2_idx, config.ROUNDS_P2, rng)
                    p2_tokens.append(expected)
                else:
                    phase = 3
                    if p3_c is None:
                        p3_c = generators.derive_phase3_increment(p2_tokens)
                    p3_idx = round_num - config.ROUNDS_P1 - config.ROUNDS_P2
                    prompt, expected = generators.generate_phase3_round(p3_idx, config.ROUNDS_P3, rng, p3_c)

                msg = strings.format_round_prompt(round_num, total, phase, prompt)
                writer.write(msg.encode("utf-8"))
                await writer.drain()

                elapsed = time.monotonic() - conn_start
                remaining_conn = config.CONNECTION_TIMEOUT - elapsed
                if remaining_conn <= 0:
                    await self._fail(writer)
                    return

                timeout = min(config.ROUND_TIMEOUT, remaining_conn)
                try:
                    raw_line = await asyncio.wait_for(reader.readline(), timeout=timeout)
                except asyncio.TimeoutError:
                    await self._fail(writer)
                    return

                if not raw_line:
                    return

                answer = raw_line.decode("utf-8", errors="replace").strip()
                if answer != expected:
                    await self._fail(writer)
                    return

            writer.write(f"{strings.SUCCESS_MESSAGE}\n{config.FLAG}\n".encode("utf-8"))
            await writer.drain()
        except (ConnectionResetError, BrokenPipeError, OSError):
            pass
        finally:
            self.active_global -= 1
            self.active_per_ip[peer_ip] -= 1
            if self.active_per_ip[peer_ip] <= 0:
                self.active_per_ip.pop(peer_ip, None)
            try:
                writer.close()
                await writer.wait_closed()
            except OSError:
                pass

    @staticmethod
    async def _fail(writer: asyncio.StreamWriter) -> None:
        try:
            writer.write(f"{strings.FAIL_MESSAGE}\n".encode("utf-8"))
            await writer.drain()
        except OSError:
            pass


async def run_server() -> None:
    relay = RelayServer()
    server = await asyncio.start_server(
        relay.handle_client,
        host=config.HOST,
        port=config.PORT,
        backlog=1024,
        reuse_address=True,
    )
    addrs = ", ".join(str(sock.getsockname()) for sock in server.sockets or [])
    logger.info("Relay listening on %s (rounds=%d, round_timeout=%.1fs, conn_timeout=%.0fs)",
                addrs, config.TOTAL_ROUNDS, config.ROUND_TIMEOUT, config.CONNECTION_TIMEOUT)

    loop = asyncio.get_running_loop()
    stop_event = asyncio.Event()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass

    async with server:
        try:
            await stop_event.wait()
        except (KeyboardInterrupt, asyncio.CancelledError):
            pass


if __name__ == "__main__":
    try:
        asyncio.run(run_server())
    except KeyboardInterrupt:
        pass
