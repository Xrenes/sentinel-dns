#!/usr/bin/env bash
# Sentinel DNS measurements - the test plan of docs/DESIGN.md section 7. Run inside the VM after install.sh:
#
#     sudo bash /opt/sentinel/scripts/measure.sh [--ip 192.168.56.10]
#
# Writes docs/results/results-<time>.md with raw outputs next to it, and copies both to the VirtualBox
# shared folder (/media/sf_sentinel/docs/results) so the Windows host sees them. Never stops at the
# first failure; the exit code is the number of failed checks.
set -uo pipefail

APP_DIR=/opt/sentinel
SERVER=192.168.56.10
QUERY_LOG=/var/log/named/queries.log
BLOCKED_TEST=amiprotected.it  # harmless test domain the Phishing Army feed lists on purpose
SHARED=/media/sf_sentinel/docs/results
STAMP=$(date +%Y%m%d-%H%M)
OUT_DIR="$APP_DIR/docs/results"
FAILED=0
ROWS=()

while [ $# -gt 0 ]; do
    case "$1" in
        --ip) SERVER=${2:?--ip needs a value}; shift 2 ;;
        --out) OUT_DIR=${2:?--out needs a value}; shift 2 ;;
        *) echo "Unknown option: $1" >&2; exit 64 ;;
    esac
done
RAW_DIR="$OUT_DIR/raw-$STAMP"
REPORT="$OUT_DIR/results-$STAMP.md"
mkdir -p "$RAW_DIR"

cell() { printf '%s' "$*" | tr '\n|' ' /' | cut -c1-90; }

record() {  # record NAME COMMAND EXPECTED OBSERVED STATUS(0 = pass)
    local verdict=PASS
    if [ "$5" != 0 ]; then
        verdict=FAIL
        FAILED=$((FAILED + 1))
    fi
    ROWS+=("| $(cell "$1") | \`$(cell "$2")\` | $(cell "$3") | $(cell "$4") | **$verdict** |")
    printf '%-44s %s\n' "$1" "$verdict"
}

raw_file() { printf '%s/%s.txt' "$RAW_DIR" "$(printf '%s' "$1" | tr -c 'A-Za-z0-9.-' '_')"; }

observed() {  # status + first answer line of a saved dig output
    local status answer
    status=$(grep -o 'status: [A-Z]*' "$1" | head -n 1)
    answer=$(awk '/^;; ANSWER SECTION:/{getline; print; exit}' "$1" | tr -s ' \t' ' ')
    printf '%s %s' "${status#status: }" "$answer"
}

dig_check() {  # dig_check NAME EXPECTED_REGEX DIG_ARGS...
    local name=$1 expected=$2 raw ok=1
    shift 2
    raw=$(raw_file "$name")
    dig "$@" >"$raw" 2>&1
    grep -Eq "$expected" "$raw" && ok=0
    record "$name" "dig $*" "$expected" "$(observed "$raw")" "$ok"
}

check_records() {
    dig_check "A www.lab.local" "IN[[:space:]]+A[[:space:]]+192\.168\.56\.20" @127.0.0.1 www.lab.local A
    dig_check "AAAA www.lab.local" "AAAA[[:space:]]+fd00:56::20" @127.0.0.1 www.lab.local AAAA
    dig_check "CNAME portal.lab.local" "CNAME[[:space:]]+www\.lab\.local\." @127.0.0.1 portal.lab.local CNAME
    dig_check "MX lab.local" "MX[[:space:]]+10 mail\.lab\.local\." @127.0.0.1 lab.local MX
    dig_check "TXT lab.local (SPF)" "v=spf1" @127.0.0.1 lab.local TXT
    dig_check "NS lab.local" "NS[[:space:]]+ns1\.lab\.local\." @127.0.0.1 lab.local NS
    dig_check "SOA lab.local" "SOA[[:space:]]+ns1\.lab\.local\. hostmaster" @127.0.0.1 lab.local SOA
    dig_check "Reverse lookup 192.168.56.20 (PTR)" "PTR[[:space:]]+www\.lab\.local\." @127.0.0.1 -x 192.168.56.20
    dig_check "Answer on the LAN address" "192\.168\.56\.20" @"$SERVER" www.lab.local A
}

check_dnssec() {
    dig_check "lab.local is signed (RRSIG)" "RRSIG[[:space:]]+SOA" @127.0.0.1 +dnssec lab.local SOA
    local raw ok=1 ksk zsk
    raw=$(raw_file "dnskey")
    dig @127.0.0.1 +dnssec lab.local DNSKEY >"$raw" 2>&1
    ksk=$(grep -Ec "DNSKEY[[:space:]]+257 " "$raw")
    zsk=$(grep -Ec "DNSKEY[[:space:]]+256 " "$raw")
    [ "$ksk" -ge 1 ] && [ "$zsk" -ge 1 ] && ok=0
    record "Separate KSK and ZSK published" "dig +dnssec lab.local DNSKEY" "257 (KSK) and 256 (ZSK)" \
        "$ksk KSK, $zsk ZSK" "$ok"
    dig_check "External answer validated (ad flag)" "flags:[^;]* ad[ ;]" @127.0.0.1 +dnssec isc.org A
}

check_firewall() {
    dig_check "Blocked name answers NXDOMAIN ($BLOCKED_TEST)" "status: NXDOMAIN" @127.0.0.1 "$BLOCKED_TEST" A
    sleep 1
    local raw ok=1
    raw=$(raw_file "rpz-log")
    grep "rpz QNAME" "$QUERY_LOG" 2>/dev/null | grep -F "$BLOCKED_TEST" | tail -n 3 >"$raw"
    [ -s "$raw" ] && ok=0
    record "Firewall rewrite logged by BIND (RPZ)" "grep 'rpz QNAME' $QUERY_LOG" "rpz QNAME NXDOMAIN rewrite" \
        "$(tail -n 1 "$raw" | sed 's/^.*rpz QNAME/rpz QNAME/')" "$ok"
    dig_check "Allowed external name resolves" "status: NOERROR" @127.0.0.1 example.com A
}

check_acl() {
    local nat_ip
    nat_ip=$(ip -o -4 route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "src") print $(i + 1)}')
    if [ -z "$nat_ip" ]; then
        record "Recursion refused outside the ACL" "dig -b <NAT address>" "REFUSED" "no NAT address found" 1
        return
    fi
    dig_check "Recursion refused outside the ACL" "status: REFUSED" -b "$nat_ip" @"$nat_ip" example.org A
}

query_ms() { dig @127.0.0.1 "$1" A +stats 2>/dev/null | awk '/Query time:/{print $4}'; }

check_cache() {
    local name="cache-test-$STAMP-$RANDOM.example.org" cold warm ok=1
    cold=$(query_ms "$name")
    warm=$(query_ms "$name")
    if [ -n "$cold" ] && [ -n "$warm" ] && [ "$warm" -le 5 ] && [ "$warm" -le "$cold" ]; then ok=0; fi
    record "Cache benefit (first vs repeated query)" "dig $name (twice)" "repeat <= 5 ms" \
        "${cold:-?} ms -> ${warm:-?} ms" "$ok"
}

check_load() {
    if ! command -v dnsperf >/dev/null 2>&1; then
        record "Load test (dnsperf, 10 s)" "dnsperf" "queries per second" "dnsperf is not installed" 1
        return
    fi
    local queries raw qps latency lost ok=1
    queries=$(raw_file "dnsperf-queries")
    raw=$(raw_file "dnsperf")
    printf '%s\n' "www.lab.local A" "mail.lab.local A" "lab.local MX" "portal.lab.local CNAME" "www.lab.local AAAA" \
        "example.com A" "isc.org A" "$BLOCKED_TEST A" >"$queries"
    dnsperf -s 127.0.0.1 -d "$queries" -l 10 -c 4 -Q 2000 >"$raw" 2>&1
    qps=$(awk '/Queries per second:/{print $4}' "$raw")
    latency=$(awk '/Average Latency/{print $4}' "$raw")
    lost=$(awk '/Queries lost:/{gsub(/[()%]/, "", $4); print $4}' "$raw")
    [ -n "$qps" ] && awk -v lost="${lost:-100}" 'BEGIN {exit !(lost < 1)}' && ok=0
    record "Load test (dnsperf, 10 s, 2000 q/s cap)" "dnsperf -s 127.0.0.1 -l 10 -Q 2000" "< 1% lost" \
        "${qps:-?} q/s, avg latency ${latency:-?} s, ${lost:-?}% lost" "$ok"
}

check_management() {
    local code ok=1 raw
    code=$(curl -sk -o /dev/null -w '%{http_code}' "https://$SERVER/login")
    [ "$code" = 200 ] && ok=0
    record "Dashboard over HTTPS" "curl -k https://$SERVER/login" "200" "$code" "$ok"
    raw=$(raw_file "dnsctl-check")
    ok=1
    /usr/local/bin/dnsctl check >"$raw" 2>&1 && ok=0
    record "dnsctl check (named-checkconf + checkzone)" "dnsctl check" "exit 0" "$(tail -n 1 "$raw")" "$ok"
}

write_report() {
    {
        echo "# Sentinel DNS - measurements $STAMP"
        echo
        echo "Server $SERVER · $(named -v 2>/dev/null) · $(. /etc/os-release && echo "$PRETTY_NAME")"
        echo
        echo "| Test | Command | Expected | Observed | Result |"
        echo "|------|---------|----------|----------|--------|"
        printf '%s\n' "${ROWS[@]}"
        echo
        echo "$(( ${#ROWS[@]} - FAILED )) of ${#ROWS[@]} checks passed. Raw outputs: raw-$STAMP/"
    } >"$REPORT"
    echo
    echo "Report: $REPORT"
    if [ -d /media/sf_sentinel ] && mkdir -p "$SHARED" 2>/dev/null && cp -r "$REPORT" "$RAW_DIR" "$SHARED/" 2>/dev/null; then
        echo "Copied to the shared folder: $SHARED"
    fi
}

check_records
check_dnssec
check_firewall
check_acl
check_cache
check_load
check_management
write_report
exit "$FAILED"
