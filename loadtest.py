"""Async HTTP load tester for Relay v2 Vercel web app (pure stdlib)."""

import argparse
import asyncio
import statistics
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from typing import List

import solve


async def run_batch(url: str, clients: int, concurrency: int) -> dict:
    """Launch `clients` HTTP solves with bounded worker threads and collect timing stats."""
    t0 = time.monotonic()
    loop = asyncio.get_running_loop()
    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        tasks = [loop.run_in_executor(pool, solve.solve_http, url) for _ in range(clients)]
        results = await asyncio.gather(*tasks, return_exceptions=True)
    wall_time = time.monotonic() - t0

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

    return {
        "clients": clients,
        "successes": successes,
        "success_rate": (successes / clients) * 100.0 if clients else 0.0,
        "wall_time": wall_time,
        "avg_time": statistics.mean(times) if times else 0.0,
        "max_time": max(times) if times else 0.0,
        "errors_sample": errors[:5],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="HTTP load test Relay v2 web app")
    parser.add_argument("--url", default="http://127.0.0.1:8000", help="Base URL of the Relay web app")
    parser.add_argument("--counts", default="50,200", help="Comma-separated client counts")
    parser.add_argument("--concurrency", type=int, default=32, help="Max concurrent client worker threads")
    args = parser.parse_args()

    counts = [int(x.strip()) for x in args.counts.split(",") if x.strip()]
    for n in counts:
        res = asyncio.run(run_batch(args.url, n, min(args.concurrency, n)))
        print(
            f"[N={res['clients']}] success={res['successes']}/{res['clients']} "
            f"({res['success_rate']:.1f}%) | wall={res['wall_time']:.2f}s | "
            f"avg_solve={res['avg_time']:.2f}s | max_solve={res['max_time']:.2f}s"
        )
        if res["errors_sample"]:
            print(f"         sample_errors={res['errors_sample']}")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
