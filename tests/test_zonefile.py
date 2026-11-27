"""Zone files generated from the database must be valid BIND syntax."""
import re
from datetime import date

import pytest

from dnscore.zonefile import ZoneMeta, next_serial, render_zone, soa_rdata

META = ZoneMeta(
    name="lab.local",
    serial=2026102101,
    primary_ns="ns1.lab.local.",
    hostmaster="hostmaster.lab.local.",
)


def rec(name, rtype, value, ttl=3600, priority=None):
    return {"name": name, "type": rtype, "value": value, "ttl": ttl, "priority": priority}


def test_header_and_soa():
    text = render_zone(META, [])
    assert "$ORIGIN lab.local." in text
    assert "$TTL 3600" in text
    assert re.search(r"IN\s+SOA\s+ns1\.lab\.local\.\s+hostmaster\.lab\.local\.\s+\(", text)
    assert "2026102101" in text


def test_adds_default_ns_when_missing():
    text = render_zone(META, [rec("www", "A", "192.168.56.20")])
    assert re.search(r"^@\s+3600\s+IN\s+NS\s+ns1\.lab\.local\.$", text, re.M)


def test_does_not_duplicate_ns():
    text = render_zone(META, [rec("@", "NS", "ns1.lab.local.")])
    assert len(re.findall(r"\sNS\s", text)) == 1


def test_mx_priority_and_txt_escaping():
    text = render_zone(
        META,
        [rec("@", "MX", "mail.lab.local.", priority=10), rec("@", "TXT", 'say "hi" \\ bye')],
    )
    assert re.search(r"IN\s+MX\s+10 mail\.lab\.local\.$", text, re.M)
    assert '"say \\"hi\\" \\\\ bye"' in text


def test_long_txt_is_split_into_255_byte_strings():
    text = render_zone(META, [rec("@", "TXT", "a" * 300)])
    assert '"' + "a" * 255 + '" "' + "a" * 45 + '"' in text


def test_records_sorted_apex_first():
    text = render_zone(META, [rec("www", "A", "192.168.56.20"), rec("@", "A", "192.168.56.10")])
    assert text.index("192.168.56.10") < text.index("192.168.56.20")


@pytest.mark.parametrize("length", [23, 24, 63])
def test_long_owner_names_keep_a_column_separator(length):
    name = "a" * length
    text = render_zone(META, [rec(name, "A", "192.168.56.50")])
    line = next(row for row in text.splitlines() if row.startswith(name))
    assert line.split()[:5] == [name, "3600", "IN", "A", "192.168.56.50"]


def test_for_zone_and_soa_rdata_share_one_definition():
    meta = ZoneMeta.for_zone("56.168.192.in-addr.arpa", 2026102101, forward_zone="lab.local")
    assert (meta.primary_ns, meta.hostmaster) == ("ns1.lab.local.", "hostmaster.lab.local.")
    assert soa_rdata(meta) == "ns1.lab.local. hostmaster.lab.local. 2026102101 3600 900 1209600 300"


def test_control_characters_are_refused_even_if_validation_is_bypassed():
    with pytest.raises(ValueError):
        render_zone(META, [rec("a\n", "A", "192.168.56.1")])
    with pytest.raises(ValueError):
        render_zone(META, [rec("x", "CNAME", "a\n.")])


def test_next_serial_starts_new_day():
    assert next_serial(2026102003, date(2026, 10, 21)) == 2026102101


def test_next_serial_increments_same_day():
    assert next_serial(2026102101, date(2026, 10, 21)) == 2026102102


def test_next_serial_never_goes_backwards():
    assert next_serial(2026103005, date(2026, 10, 21)) == 2026103006
