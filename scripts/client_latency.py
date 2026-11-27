"""Latency of the Sentinel DNS server as a LAN client sees it (run on the Windows host or a client VM).

    python scripts/client_latency.py [--server 192.168.56.10] [--rounds 100] [--timeout 2] [--pause 0]
                                     [--out docs/results]

One warm-up round (fills BIND's cache, not counted), then ROUNDS sequential rounds over PROBES. Writes
docs/results/client-latency-<time>.md with percentiles per kind of answer. Exit code 1 when any query got
no answer or an unexpected response code.
"""
from __future__ import annotations

import argparse
import ipaddress
import math
import sys
import time
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

import dns.exception
import dns.flags
import dns.message
import dns.query
import dns.rcode

DEFAULT_OUT = Path(__file__).resolve().parent.parent / "docs" / "results"
MAX_ROUNDS = 100_000
MAX_TIMEOUT = 30.0
MAX_PAUSE = 60.0

Exchange = Callable[[dns.message.Message, str, float], dns.message.Message]


@dataclass(frozen=True)
class Probe:
    label: str
    name: str
    rtype: str
    expected: str  # response code


PROBES = (
    Probe("Authoritative A", "www.lab.local", "A", "NOERROR"),
    Probe("Authoritative MX", "lab.local", "MX", "NOERROR"),
    Probe("Reverse PTR", "20.56.168.192.in-addr.arpa", "PTR", "NOERROR"),
    Probe("Recursive, from cache", "example.com", "A", "NOERROR"),
    Probe("Recursive, DNSSEC-validated", "isc.org", "A", "NOERROR"),
    Probe("Blocked by RPZ", "amiprotected.it", "A", "NXDOMAIN"),  # test domain the Phishing Army feed lists
)


@dataclass(frozen=True)
class ProbeResult:
    probe: Probe
    latencies_ms: tuple[float, ...]  # every answered query, whatever its response code
    timeouts: int                    # no answer (timeout or network error)
    other_rcodes: tuple[str, ...]    # answers with a response code other than the expected one

    @property
    def unexpected(self) -> int:
        return len(self.other_rcodes)

    @property
    def sent(self) -> int:
        return len(self.latencies_ms) + self.timeouts

    @property
    def failed(self) -> int:
        return self.timeouts + self.unexpected


def udp_exchange(query: dns.message.Message, server: str, timeout: float) -> dns.message.Message:
    response = dns.query.udp(query, server, timeout=timeout)
    if response.flags & dns.flags.TC:
        response = dns.query.tcp(query, server, timeout=timeout)
    return response


def percentile(values: Sequence[float], q: int) -> float | None:
    """Nearest-rank percentile; None for no values."""
    if not values:
        return None
    ordered = sorted(values)
    return ordered[max(1, math.ceil(q * len(ordered) / 100)) - 1]


def _ask(probe: Probe, server: str, timeout: float, exchange: Exchange,
         clock: Callable[[], float]) -> tuple[float | None, str]:
    query = dns.message.make_query(probe.name, probe.rtype)
    start = clock()
    try:
        response = exchange(query, server, timeout)
    except (dns.exception.Timeout, OSError):
        return None, "NO ANSWER"
    return round((clock() - start) * 1000, 3), dns.rcode.to_text(response.rcode())


def _result(probe: Probe, samples: Sequence[tuple[float | None, str]]) -> ProbeResult:
    answered = [(ms, rcode) for ms, rcode in samples if ms is not None]
    return ProbeResult(probe, tuple(ms for ms, _ in answered), len(samples) - len(answered),
                       tuple(rcode for _, rcode in answered if rcode != probe.expected))


def measure(server: str, rounds: int, *, probes: Sequence[Probe] = PROBES, exchange: Exchange = udp_exchange,
            clock: Callable[[], float] = time.perf_counter, timeout: float = 2.0, pause: float = 0.0,
            sleep: Callable[[float], None] = time.sleep) -> tuple[ProbeResult, ...]:
    """One warm-up round (fills the resolver cache), then `rounds` counted rounds, `pause` seconds apart."""
    def one_round() -> tuple[tuple[float | None, str], ...]:
        return tuple(_ask(probe, server, timeout, exchange, clock) for probe in probes)

    def paused_round() -> tuple[tuple[float | None, str], ...]:
        if pause > 0:
            sleep(pause)
        return one_round()

    one_round()
    table = [paused_round() for _ in range(rounds)]
    return tuple(_result(probe, [row[index] for row in table]) for index, probe in enumerate(probes))


def _ms(value: float | None) -> str:
    return "—" if value is None else f"{value:.1f}"


def _row(result: ProbeResult) -> str:
    probe, values = result.probe, result.latencies_ms
    stats = " | ".join(_ms(value) for value in (percentile(values, 50), percentile(values, 95),
                                                percentile(values, 99), max(values, default=None)))
    others = ", ".join(f"{code} ×{count}" for code, count in Counter(result.other_rcodes).items()) or "—"
    return (f"| {probe.label} | `{probe.name} {probe.rtype}` | {probe.expected} | {result.sent} | "
            f"{result.sent - result.failed} | {result.timeouts} | {others} | {stats} |\n")


def render(results: Sequence[ProbeResult], *, server: str, rounds: int, stamp: str, pause: float = 0.0) -> str:
    every = [ms for result in results for ms in result.latencies_ms]
    total = sum(result.sent for result in results)
    failed = sum(result.failed for result in results)
    paced = f", {pause * 1000:.0f} ms pause between rounds" if pause > 0 else ""
    return (
        f"# Sentinel DNS - LAN-client latency {stamp}\n\n"
        f"Server {server} · {rounds} rounds after one warm-up round{paced} · sequential UDP queries from this client\n\n"
        "| Query | Question | Expected | Sent | OK | No answer | Other answer | p50 ms | p95 ms | p99 ms | max ms |\n"
        "|-------|----------|----------|------|----|-----------|--------------|--------|--------|--------|--------|\n"
        + "".join(_row(result) for result in results)
        + f"\n{total - failed} of {total} queries answered as expected. All answers: p50 {_ms(percentile(every, 50))} ms,"
        f" p95 {_ms(percentile(every, 95))} ms, max {_ms(max(every, default=None))} ms.\n"
    )


def _bounded(kind: type, low: float, high: float) -> Callable[[str], float]:
    def parse(text: str) -> float:
        try:
            value = kind(text)
        except ValueError as error:
            raise argparse.ArgumentTypeError(f"not a number: {text}") from error
        if not low <= value <= high:
            raise argparse.ArgumentTypeError(f"must be between {low} and {high}")
        return value
    return parse


def _address(text: str) -> str:
    try:
        return str(ipaddress.ip_address(text))
    except ValueError as error:
        raise argparse.ArgumentTypeError(f"not an IP address: {text}") from error


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Measure Sentinel DNS latency from a LAN client.")
    parser.add_argument("--server", type=_address, default="192.168.56.10", help="DNS server address")
    parser.add_argument("--rounds", type=_bounded(int, 1, MAX_ROUNDS), default=100, help="rounds over all probes")
    parser.add_argument("--timeout", type=_bounded(float, 0.001, MAX_TIMEOUT), default=2.0, help="seconds per query")
    parser.add_argument("--pause", type=_bounded(float, 0.0, MAX_PAUSE), default=0.0,
                        help="seconds between rounds, e.g. 0.06 keeps each name below BIND's rate limit (20/s)")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="folder for the Markdown report")
    return parser


def main(argv: Sequence[str] | None = None, *, exchange: Exchange = udp_exchange) -> int:
    args = _parser().parse_args(argv)
    results = measure(args.server, args.rounds, exchange=exchange, timeout=args.timeout, pause=args.pause)
    stamp = datetime.now().strftime("%Y%m%d-%H%M")
    text = render(results, server=args.server, rounds=args.rounds, stamp=stamp, pause=args.pause)
    args.out.mkdir(parents=True, exist_ok=True)
    path = args.out / f"client-latency-{stamp}.md"
    path.write_text(text, encoding="utf-8")
    sys.stdout.write(f"{text}\nReport: {path}\n")
    return 0 if all(result.failed == 0 for result in results) else 1


if __name__ == "__main__":
    sys.exit(main())
