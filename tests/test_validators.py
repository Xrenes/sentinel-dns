"""Input validation is the first line of defence before anything reaches a zone file."""
import pytest

from dnscore import validators
from dnscore.validators import (
    ValidationError,
    normalize_domain,
    validate_cidr,
    validate_ip,
    validate_password,
    validate_record,
    validate_ttl,
    validate_username,
)

ZONE = "lab.local"
REVERSE = "56.168.192.in-addr.arpa"


def forward(**payload):
    return validate_record(ZONE, "forward", payload)


def test_overlong_names_are_rejected_before_idna_encoding(monkeypatch):
    def refuse(*_args):
        raise AssertionError("punycode encoding is quadratic - it must never see over-long input")

    monkeypatch.setattr(validators, "_to_ascii", refuse)
    with pytest.raises(ValidationError, match="too long"):
        normalize_domain("域" * 300 + ".com")
    with pytest.raises(ValidationError, match="too long"):
        forward(type="CNAME", name="alias", value="域" * 300 + ".com")


class TestNormalizeDomain:
    def test_lowercases_and_strips_trailing_dot(self):
        assert normalize_domain("  WWW.Example.COM. ") == "www.example.com"

    def test_converts_unicode_to_punycode(self):
        assert normalize_domain("bücher.example") == "xn--bcher-kva.example"

    def test_allows_underscore_service_labels(self):
        assert normalize_domain("_sip._tcp.example.com") == "_sip._tcp.example.com"

    @pytest.mark.parametrize(
        "value",
        ["", "   ", "localhost", "exa mple.com", "-bad.com", "bad-.com", "a..b.com", "example.123", None, 42],
    )
    def test_rejects_invalid(self, value):
        with pytest.raises(ValidationError):
            normalize_domain(value)

    def test_rejects_overlong_label(self):
        with pytest.raises(ValidationError):
            normalize_domain("a" * 64 + ".com")

    def test_rejects_overlong_name(self):
        with pytest.raises(ValidationError):
            normalize_domain(".".join(["a" * 60] * 5) + ".com")

    @pytest.mark.parametrize("value", ["evil.com\n.", "evil.com\n", "evil\n.com", "evil.com\r.", "evil.com\t."])
    def test_rejects_control_characters(self, value):
        with pytest.raises(ValidationError):
            normalize_domain(value)


class TestAddresses:
    def test_ipv4_and_ipv6(self):
        assert validate_ip("192.168.56.10") == "192.168.56.10"
        assert validate_ip("FD00:56:0:0::20") == "fd00:56::20"

    def test_version_mismatch(self):
        with pytest.raises(ValidationError):
            validate_ip("fd00::1", version=4)

    @pytest.mark.parametrize("value", ["not-an-ip", "300.1.1.1", ""])
    def test_bad_ip(self, value):
        with pytest.raises(ValidationError):
            validate_ip(value)

    def test_scoped_ipv6_is_rejected(self):
        with pytest.raises(ValidationError):
            validate_ip("fe80::1%eth0")

    def test_cidr_is_normalised(self):
        assert validate_cidr("192.168.56.7/24") == "192.168.56.0/24"

    def test_bad_cidr(self):
        with pytest.raises(ValidationError):
            validate_cidr("192.168.56.0/33")


class TestTtl:
    def test_accepts_numbers_and_numeric_strings(self):
        assert validate_ttl(3600) == 3600
        assert validate_ttl("300") == 300

    @pytest.mark.parametrize("value", [59, 604801, "abc", None, 1.5, True])
    def test_rejects_invalid(self, value):
        with pytest.raises(ValidationError):
            validate_ttl(value)


class TestRecords:
    def test_a_record(self):
        rec = forward(type="a", name="WWW", value="192.168.56.20", ttl=3600)
        assert (rec.type, rec.name, rec.value, rec.ttl, rec.priority) == ("A", "www", "192.168.56.20", 3600, None)

    def test_fqdn_name_is_made_relative(self):
        assert forward(type="A", name="files.lab.local.", value="192.168.56.30").name == "files"

    def test_zone_name_becomes_apex(self):
        assert forward(type="A", name="lab.local", value="192.168.56.10").name == "@"

    def test_default_ttl(self):
        assert forward(type="A", name="@", value="192.168.56.10").ttl == 3600

    def test_a_rejects_ipv6(self):
        with pytest.raises(ValidationError):
            forward(type="A", name="www", value="fd00::20")

    def test_aaaa_record(self):
        assert forward(type="AAAA", name="www", value="fd00:56::20").value == "fd00:56::20"

    def test_cname_relative_target_is_expanded(self):
        assert forward(type="CNAME", name="portal", value="www").value == "www.lab.local."

    def test_cname_fqdn_target_gets_trailing_dot(self):
        assert forward(type="CNAME", name="docs", value="example.com").value == "example.com."

    def test_cname_at_apex_rejected(self):
        with pytest.raises(ValidationError):
            forward(type="CNAME", name="@", value="www")

    def test_mx_record_and_priority_range(self):
        rec = forward(type="MX", name="@", value="mail", priority=10)
        assert (rec.priority, rec.value) == (10, "mail.lab.local.")
        with pytest.raises(ValidationError):
            forward(type="MX", name="@", value="mail", priority=70000)

    def test_txt_record(self):
        assert forward(type="TXT", name="@", value="v=spf1 mx -all").value == "v=spf1 mx -all"

    @pytest.mark.parametrize("value", ["line1\nline2", "café", "", "a" * 1025])
    def test_txt_rejects_unsafe_text(self, value):
        with pytest.raises(ValidationError):
            forward(type="TXT", name="@", value=value)

    def test_wildcard_and_underscore_names(self):
        assert forward(type="A", name="*.dev", value="192.168.56.50").name == "*.dev"
        assert forward(type="TXT", name="_dmarc", value="v=DMARC1; p=none").name == "_dmarc"

    @pytest.mark.parametrize("name", ["bad name", "-www", "www-", "a..b", "dev.*"])
    def test_invalid_names(self, name):
        with pytest.raises(ValidationError):
            forward(type="A", name=name, value="192.168.56.20")

    def test_ptr_in_reverse_zone(self):
        rec = validate_record(REVERSE, "reverse", {"type": "PTR", "name": "20", "value": "www.lab.local"})
        assert (rec.name, rec.value) == ("20", "www.lab.local.")

    @pytest.mark.parametrize("payload", [
        {"type": "A", "name": "a\n.", "value": "192.168.56.1"},
        {"type": "A", "name": "a\n", "value": "192.168.56.1"},
        {"type": "CNAME", "name": "x", "value": "a\n."},
        {"type": "NS", "name": "@", "value": "ns1\n.example.com"},
        {"type": "MX", "name": "@", "value": "mail\n.", "priority": 10},
    ])
    def test_newlines_never_reach_the_zone_file(self, payload):
        with pytest.raises(ValidationError):
            validate_record(ZONE, "forward", payload)

    @pytest.mark.parametrize("name", ["abc", "256", "1.2.3.4.5", "²", "1\n", "0x1"])
    def test_reverse_names_must_be_octets(self, name):
        with pytest.raises(ValidationError):
            validate_record(REVERSE, "reverse", {"type": "PTR", "name": name, "value": "www.lab.local"})

    def test_reverse_targets_must_be_fully_qualified(self):
        with pytest.raises(ValidationError):
            validate_record(REVERSE, "reverse", {"type": "PTR", "name": "40", "value": "printer"})
        with pytest.raises(ValidationError):
            validate_record(REVERSE, "reverse", {"type": "NS", "name": "@", "value": "ns1"})
        rec = validate_record(REVERSE, "reverse", {"type": "PTR", "name": "40", "value": "printer.lab.local"})
        assert rec.value == "printer.lab.local."

    def test_type_must_match_zone_kind(self):
        with pytest.raises(ValidationError):
            forward(type="PTR", name="www", value="www.lab.local")
        with pytest.raises(ValidationError):
            validate_record(REVERSE, "reverse", {"type": "A", "name": "20", "value": "192.168.56.20"})

    def test_unknown_type(self):
        with pytest.raises(ValidationError):
            forward(type="SRV", name="www", value="x")


class TestAccounts:
    def test_username_is_normalised(self):
        assert validate_username(" Alice_01 ") == "alice_01"

    @pytest.mark.parametrize("value", ["ab", "with space", "x" * 33, "bad!", "", None])
    def test_bad_usernames(self, value):
        with pytest.raises(ValidationError):
            validate_username(value)

    def test_password_length(self):
        assert validate_password("long-enough") == "long-enough"
        with pytest.raises(ValidationError):
            validate_password("short")
        with pytest.raises(ValidationError):
            validate_password("nine-char")
        with pytest.raises(ValidationError):
            validate_password("x" * 129)

    @pytest.mark.parametrize("value", ["password123", "1234567890", "qwertyuiop", "aaaaaaaaaaaa"])
    def test_password_rejects_common_or_trivial(self, value):
        with pytest.raises(ValidationError):
            validate_password(value)

    def test_password_must_not_contain_username(self):
        with pytest.raises(ValidationError):
            validate_password("alice-2026-pass", username="alice")
        assert validate_password("totally-different", username="alice") == "totally-different"


def test_srv_record_is_validated_and_normalised():
    from dnscore.validators import validate_record
    rec = validate_record("lab.local", "forward", {"name": "_ldap._tcp", "type": "SRV", "value": "5 389 files",
                                                   "priority": 10})
    assert (rec.name, rec.value, rec.priority) == ("_ldap._tcp", "5 389 files.lab.local.", 10)
    for bad in ({"name": "ldap", "value": "5 389 files"}, {"name": "_ldap._tcp", "value": "5 99999 files"},
                {"name": "_ldap._tcp", "value": "389 files"}):
        with pytest.raises(ValidationError):
            validate_record("lab.local", "forward", {"type": "SRV", **bad})


def test_caa_record_is_validated_and_normalised():
    from dnscore.validators import validate_record
    rec = validate_record("lab.local", "forward", {"name": "@", "type": "CAA", "value": "0 ISSUE letsencrypt.org"})
    assert rec.value == '0 issue "letsencrypt.org"'
    for bad in ("0 issue", "300 issue ca.org", "0 owner ca.org", '0 issue "a"b"'):
        with pytest.raises(ValidationError):
            validate_record("lab.local", "forward", {"name": "@", "type": "CAA", "value": bad})
