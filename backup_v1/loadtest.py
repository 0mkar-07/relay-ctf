"""Async load tester for Relay: runs N parallel solve_connection tasks and samples CPU/RAM/sockets."""

import argparse
import asyncio
import os
import statistics
import subprocess
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from typing import List, Optional, Tuple

import config
import solve


def _sample_docker_stats(container: str) -> Optional[Tuple[str, str]]:
    """Return (cpu_pct, mem_usage) from `docker stats --no-stream`, or None on error."""
    try:
        out = subprocess.check_output(
            ["docker", "stats", "--no-stream", "--format", "{{.CPUPerc}}|{{.MemUsage}}", container],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=3,
        ).strip()
        if "|" in out:
            cpu, mem = out.split("|", 1)
            return cpu.strip(), mem.strip()
    except (subprocess.SubprocessError, FileNotFoundError):
        pass
    return None


def _sample_container_fds(container: str) -> Optional[int]:
    """Return open fd count of PID 1 inside container if /proc is readable."""
    try:
        out = subprocess.check_output(
            ["docker", "exec", container, "sh", "-c", "ls /proc/1/fd 2>/dev/null | wc -l"],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=3,
        ).strip()
        return int(out)
    except (subprocess.SubprocessError, ValueError, FileNotFoundError):
        return None


async def _monitor_loop(
    container: str,
    stop_event: asyncio.Event,
    samples: List[Tuple[str, str, Optional[int]]],
    interval: float = 1.0,
) -> None:
    while not stop_event.is_set():
        stats = await asyncio.to_thread(_sample_docker_stats, container)
        fds = await asyncio.to_thread(_sample_container_fds, container)
        if stats is not None:
            samples.append((stats[0], stats[1], fds))
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=interval)
        except asyncio.TimeoutError:
            pass


async def run_batch(host: str, port: int, clients: int, container: Optional[str]) -> dict:
    """Launch `clients` parallel solvers and collect timing & resource stats."""
    stop_event = asyncio.Event()
    samples: List[Tuple[str, str, Optional[int]]] = []
    monitor_task = None
    if container:
        monitor_task = asyncio.create_task(_monitor_loop(container, stop_event, samples))

    t0 = time.monotonic()
    workers = max(2, os.cpu_count() or 4)
    with ProcessPoolExecutor(max_workers=workers) as pool:
        tasks = [
            asyncio.create_task(solve.solve_connection(host, port, timeout=30.0, p3_executor=pool))
            for _ in range(clients)
        ]
        results = await asyncio.gather(*tasks, return_exceptions=True)
    wall_time = time.monotonic() - t0

    stop_event.set()
    if monitor_task:
        await monitor_task

    successes = 0
    times: List[float] = []
    errors: List[str] = []
    for res in results:
        if isinstance(res, Exception):
            errors.append(repr(res))
        else:
            ok, msg, elapsed = res
            if ok:
                successes += 1
                times.append(elapsed)
            else:
                errors.append(msg)

    # Take one final sample if none were captured (e.g. very fast batch)
    if container and not samples:
        st = _sample_docker_stats(container)
        fds = _sample_container_fds(container)
        if st:
            samples.append((st[0], st[1], fds))

    avg_t = statistics.mean(times) if times else 0.0
    max_t = max(times) if times else 0.0
    return {
        "clients": clients,
        "successes": successes,
        "success_rate": (successes / clients) * 100.0 if clients else 0.0,
        "wall_time": wall_time,
        "avg_time": avg_t,
        "max_time": max_t,
        "samples": samples,
        "errors_sample": errors[:5],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Load test Relay CTF server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=config.PORT)
    parser.add_argument("--counts", default="100,400,800", help="Comma-separated client counts")
    parser.add_argument("--container", default="relay-ctf", help="Docker container name for stats (empty to disable)")
    args = parser.parse_args()

    counts = [int(x.strip()) for x in args.counts.split(",") if x.strip()]
    container = None if args.container.lower() in ("", "none") else args.container

    for n in counts:
        res = asyncio.run(run_batch(args.host, args.port, n, container))
        print(
            f"[N={res['clients']}] success={res['successes']}/{res['clients']} "
            f"({res['success_rate']:.1f}%) | wall={res['wall_time']:.2f}s | "
            f"avg_solve={res['avg_time']:.2f}s | max_solve={res['max_time']:.2f}s"
        )
        if res["samples"]:
            cpus = [s[0] for s in res["samples"]]
            mems = [s[1] for s in res["samples"]]
            fds = [s[2] for s in res["samples"] if s[2] is not None]
            max_fd_str = str(max(fds)) if fds else "n/a"
            print(f"         samples={len(res['samples'])} | cpu={cpus[-1]} (peak_samples={cpus}) | mem={mems[-1]} | max_open_fds={max_fd_str}")
        if res["errors_sample"]:
            print(f"         sample_errors={res['errors_sample']}")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
