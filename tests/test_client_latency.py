"""scripts/client_latency.py: LAN-client latency measurement (no network: the DNS exchange is faked)."""
import importlib.util
import sys
from pathlib import Path

import dns.exception
import dns.message
import dns.rcode
import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "client_latency.py"
spec = importlib.util.spec_from_file_location("client_latency", SCRIPT)
client_latency = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = client_latency  # dataclasses look their module up while it executes
spec.loader.exec_module(client_latency)


def fake_exchange(answers: dict[str, str]):
    """Answer each name with the given rcode; "TIMEOUT" raises like dnspython does."""
    def exchange(query: dns.message.Message, server: str, timeout: float) -> dns.message.Message:
        rcode = answers[query.question[0].name.to_text(omit_final_dot=True)]
        if rcode == "TIMEOUT":
            raise dns.exception.Timeout()
        response = dns.message.make_response(query)
        response.set_rcode(dns.rcode.from_text(rcode))
        return response
    return exchange


def steady_clock(step_ms: float):
    ticks = iter(range(10_000))
    return lambda: next(ticks) * step_ms / 1000


def test_percentile_is_nearest_rank():
    values = [float(v) for v in range(1, 101)]
    assert client_latency.percentile(values, 50) == 50.0
    assert client_latency.percentile(values, 95) == 95.0
    assert client_latency.percentile(values, 99) == 99.0
    assert client_latency.percentile([7.0], 99) == 7.0


def test_percentile_of_nothing_is_none():
    assert client_latency.percentile([], 50) is None


def test_measure_counts_answers_timeouts_and_wrong_rcodes():
    probes = (client_latency.Probe("auth", "www.lab.local", "A", "NOERROR"),
              client_latency.Probe("blocked", "bad.example", "A", "NXDOMAIN"),
              client_latency.Probe("down", "slow.example", "A", "NOERROR"))
    exchange = fake_exchange({"www.lab.local": "NOERROR", "bad.example": "NOERROR", "slow.example": "TIMEOUT"})

    results = client_latency.measure("192.0.2.1", 3, probes=probes, exchange=exchange, clock=steady_clock(2.0))

    by_label = {result.probe.label: result for result in results}
    assert by_label["auth"].latencies_ms == (2.0, 2.0, 2.0) and by_label["auth"].timeouts == 0
    assert by_label["blocked"].unexpected == 3            # answered, but not blocked
    assert by_label["down"].timeouts == 3 and by_label["down"].latencies_ms == ()


def test_warm_up_round_is_not_counted():
    probes = (client_latency.Probe("auth", "www.lab.local", "A", "NOERROR"),)
    calls = []

    def exchange(query, server, timeout):
        calls.append(server)
        return dns.message.make_response(query)

    results = client_latency.measure("192.0.2.1", 2, probes=probes, exchange=exchange, clock=steady_clock(1.0))
    assert len(calls) == 3 and len(results[0].latencies_ms) == 2


def test_pause_is_taken_between_rounds_only():
    probes = (client_latency.Probe("auth", "www.lab.local", "A", "NOERROR"),)
    pauses = []
    client_latency.measure("192.0.2.1", 3, probes=probes, exchange=fake_exchange({"www.lab.local": "NOERROR"}),
                           clock=steady_clock(1.0), pause=0.05, sleep=pauses.append)
    assert pauses == [0.05, 0.05, 0.05]   # after the warm-up round and between the counted rounds


def test_report_mentions_the_pause():
    probes = (client_latency.Probe("auth", "www.lab.local", "A", "NOERROR"),)
    results = client_latency.measure("192.0.2.1", 1, probes=probes, exchange=fake_exchange({"www.lab.local": "NOERROR"}),
                                     clock=steady_clock(1.0))
    text = client_latency.render(results, server="192.0.2.1", rounds=1, stamp="20261026-0600", pause=0.05)
    assert "50 ms pause between rounds" in text


def test_report_has_a_row_per_probe_and_the_method():
    probes = (client_latency.Probe("Authoritative A", "www.lab.local", "A", "NOERROR"),)
    results = client_latency.measure("192.0.2.1", 4, probes=probes, exchange=fake_exchange({"www.lab.local": "NOERROR"}),
                                     clock=steady_clock(3.0))
    text = client_latency.render(results, server="192.0.2.1", rounds=4, stamp="20261026-0600")
    assert "| Authoritative A | `www.lab.local A` | NOERROR | 4 | 4 | 0 | — | 3.0 | 3.0 | 3.0 | 3.0 |" in text
    assert "192.0.2.1" in text and "4 rounds" in text


def test_report_separates_missing_answers_from_other_response_codes():
    probes = (client_latency.Probe("Blocked", "bad.example", "A", "NXDOMAIN"),
              client_latency.Probe("Down", "slow.example", "A", "NOERROR"))
    exchange = fake_exchange({"bad.example": "SERVFAIL", "slow.example": "TIMEOUT"})
    results = client_latency.measure("192.0.2.1", 2, probes=probes, exchange=exchange, clock=steady_clock(1.0))
    text = client_latency.render(results, server="192.0.2.1", rounds=2, stamp="20261026-0600")
    assert "| Blocked | `bad.example A` | NXDOMAIN | 2 | 0 | 0 | SERVFAIL ×2 |" in text
    assert "| Down | `slow.example A` | NOERROR | 2 | 0 | 2 | — | — | — | — | — |" in text


def test_main_writes_the_report(tmp_path, capsys):
    exchange = fake_exchange({probe.name: probe.expected for probe in client_latency.PROBES})
    code = client_latency.main(["--server", "192.0.2.1", "--rounds", "2", "--out", str(tmp_path)], exchange=exchange)
    written = list(tmp_path.glob("client-latency-*.md"))
    assert code == 0 and len(written) == 1
    assert "Blocked by RPZ" in written[0].read_text(encoding="utf-8")
    assert "client-latency-" in capsys.readouterr().out


def test_main_reports_failures_in_the_exit_code(tmp_path):
    answers = {probe.name: "TIMEOUT" for probe in client_latency.PROBES}
    code = client_latency.main(["--server", "192.0.2.1", "--rounds", "1", "--out", str(tmp_path)],
                               exchange=fake_exchange(answers))
    assert code == 1


@pytest.mark.parametrize("argv", [["--rounds", "0"], ["--server", "not-an-ip"], ["--timeout", "0"],
                                  ["--pause", "-1"], ["--pause", "61"]])
def test_main_rejects_bad_arguments(argv, tmp_path):
    with pytest.raises(SystemExit):
        client_latency.main([*argv, "--out", str(tmp_path)])
