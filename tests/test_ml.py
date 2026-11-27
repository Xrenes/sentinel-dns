"""The heuristic ML detector must separate normal domains from generated / phishing ones."""
import random

import pytest

from dnscore.demo.traffic import generate_dga
from dnscore.ml import score_domain


@pytest.mark.parametrize(
    "domain",
    [
        "google.com",
        "facebook.com",
        "github.com",
        "stackoverflow.com",
        "daffodilvarsity.edu.bd",
        "login.microsoftonline.com",
        "www.lab.local",
    ],
)
def test_popular_domains_score_low(domain):
    result = score_domain(domain)
    assert result.score < 0.5
    assert result.label == "benign"


def test_generated_domain_scores_high():
    result = score_domain("xk2j9q7vbn4zt.biz")
    assert result.score >= 0.85
    assert result.label == "malicious"
    assert any("entropy" in reason.lower() for reason in result.reasons)


def test_phishing_style_domain_scores_high():
    result = score_domain("secure-login-paypa1-verify.top")
    assert result.score >= 0.85
    assert any("keyword" in reason.lower() for reason in result.reasons)


def test_simulator_dga_domains_are_always_detected():
    rng = random.Random(7)
    scores = [score_domain(generate_dga(rng)).score for _ in range(300)]
    assert min(scores) >= 0.85


def test_result_is_bounded_and_exposes_features():
    result = score_domain("example.com")
    assert 0.0 <= result.score <= 1.0
    assert {"entropy", "length", "digit_ratio", "vowel_ratio"} <= set(result.features)


def test_single_label_and_reverse_names_are_not_scored():
    assert score_domain("localhost").score == 0.0
    assert score_domain("20.56.168.192.in-addr.arpa").score == 0.0
