#!/usr/bin/env bash
# Sentinel DNS installer for Ubuntu 24.04 (the VirtualBox lab VM). Run as root inside the VM:
#
#     sudo bash /media/sf_sentinel/scripts/install.sh
#
# Installs BIND 9 and its tools, gives the host-only adapter the static address 192.168.56.10/24,
# installs Sentinel to /opt/sentinel (service user "sentinel"), lets Sentinel generate BIND's
# configuration, zones and response-policy zone, and publishes the dashboard over HTTPS (nginx).
#
# Options:
#   --ip CIDR        DNS server address on the host-only network (default 192.168.56.10/24)
#   --iface NAME     host-only interface (default: the interface that does not carry the default route)
#   --source DIR     project to install (default: the folder above this script)
#   --no-network     do not configure a static address (WSL or a host without a host-only adapter)
#   --hotspot-net CIDR  laptop-hotspot clients reach the server through the Windows host (default
#                    192.168.137.0/24, Windows Mobile Hotspot; "none" for no route)
#   --skip-measure   do not run scripts/measure.sh at the end
#   --dry-run        print what would change and change nothing
# Safe to run again: every step checks what is already in place.
set -euo pipefail

SOURCE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP_DIR=/opt/sentinel
ENV_FILE=/etc/sentinel/sentinel.env
TLS_DIR=/etc/sentinel/tls
CONF_DIR=/etc/bind/sentinel
ZONE_DIR=/var/lib/bind/sentinel
KEY_DIR=/var/lib/bind/keys
LOG_DIR=/var/log/named
SERVER_CIDR=192.168.56.10/24
HOTSPOT_NET=192.168.137.0/24
HOST_GATEWAY=192.168.56.1
IFACE=""
DRY_RUN=0
SKIP_MEASURE=0
NO_NETWORK=0
INSTALL_LOG=/var/log/sentinel-install.log
PACKAGES=(bind9 bind9-utils bind9-dnsutils dnsperf python3-venv nginx openssl rsync curl)

say() { printf '\n==> %s\n' "$*"; }
note() { printf '    %s\n' "$*"; }
die() { printf '\nERROR: %s\n' "$*" >&2; exit 1; }

run() {  # every command that changes the system goes through here (--dry-run only prints it)
    if [ "$DRY_RUN" = 1 ]; then
        printf '    [dry-run] %s\n' "$*"
        return 0
    fi
    "$@"
}

put_file() {  # put_file PATH MODE OWNER GROUP < content
    local path=$1 mode=$2 owner=$3 group=$4
    if [ "$DRY_RUN" = 1 ]; then
        cat >/dev/null
        printf '    [dry-run] write %s (%s %s:%s)\n' "$path" "$mode" "$owner" "$group"
        return 0
    fi
    install -D -m "$mode" -o "$owner" -g "$group" /dev/stdin "$path"
}

parse_args() {
    while [ $# -gt 0 ]; do
        case "$1" in
            --ip) SERVER_CIDR=${2:?--ip needs a value}; shift 2 ;;
            --iface) IFACE=${2:?--iface needs a value}; shift 2 ;;
            --hotspot-net) HOTSPOT_NET=${2:?--hotspot-net needs a value}; shift 2 ;;
            --source) SOURCE_DIR=$(cd "${2:?--source needs a value}" && pwd); shift 2 ;;
            --no-network) NO_NETWORK=1; shift ;;
            --skip-measure) SKIP_MEASURE=1; shift ;;
            --dry-run) DRY_RUN=1; shift ;;
            -h|--help) sed -n '2,/^[^#]/{/^#/p}' "${BASH_SOURCE[0]}"; exit 0 ;;
            *) die "Unknown option: $1 (see --help)" ;;
        esac
    done
}

check_system() {
    [ -f "$SOURCE_DIR/run.py" ] && [ -d "$SOURCE_DIR/dnscore" ] || die "$SOURCE_DIR is not the Sentinel project"
    [ "$DRY_RUN" = 1 ] && return 0
    [ "$(id -u)" -eq 0 ] || die "Run as root: sudo bash $0"
    # shellcheck disable=SC1091
    . /etc/os-release
    [ "${ID:-}" = ubuntu ] || note "Warning: written for Ubuntu 24.04, this is ${PRETTY_NAME:-unknown}"
}

wait_for_package_manager() {  # a VM that was just started often runs its automatic updates first
    local waited=0
    [ "$DRY_RUN" = 1 ] && return 0
    while fuser /var/lib/dpkg/lock-frontend /var/lib/dpkg/lock /var/lib/apt/lists/lock >/dev/null 2>&1; do
        [ "$waited" = 0 ] && note "automatic updates are using apt - waiting for them to finish"
        [ "$waited" -ge 900 ] && die "apt is still busy after 15 minutes - run this script again later"
        sleep 5
        waited=$((waited + 5))
    done
}

install_packages() {
    say "BIND 9, tools, Python and nginx"
    wait_for_package_manager
    run apt-get -o DPkg::Lock::Timeout=600 update -qq
    run env DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=600 install -y -qq "${PACKAGES[@]}"
}

detect_iface() {
    if [ -n "$IFACE" ]; then
        echo "$IFACE"
        return 0
    fi
    local default_if
    default_if=$(ip -o route show default 2>/dev/null | awk '{print $5; exit}')
    ip -o link show | awk -F': ' '{print $2}' | cut -d@ -f1 \
        | grep -Ev '^(lo|docker|virbr|veth|br-)' | grep -vx "${default_if:-none}" | head -n 1
}

configure_network() {
    say "Host-only network address ${SERVER_CIDR}"
    local iface address=${SERVER_CIDR%/*}
    if [ "$NO_NETWORK" = 1 ]; then
        note "skipped (--no-network): the server answers on $address"
        return 0
    fi
    iface=$(detect_iface || true)
    if [ -z "$iface" ]; then
        [ "$DRY_RUN" = 1 ] && { note "no host-only interface found (dry run continues)"; return 0; }
        die "No host-only adapter found. Power the VM off, run scripts\\vm\\setup-vm.ps1 on Windows, start the VM, run this again."
    fi
    if ip -o -4 addr show dev "$iface" 2>/dev/null | grep -q " ${address}/"; then
        note "$iface already has $address"
        return 0
    fi
    if command -v nmcli >/dev/null 2>&1 && systemctl is-active --quiet NetworkManager; then
        if nmcli -t -f NAME connection show | grep -qx sentinel-hostonly; then
            run nmcli connection delete sentinel-hostonly
        fi
        local routes=()
        [ "$HOTSPOT_NET" != none ] && routes=(ipv4.routes "$HOTSPOT_NET $HOST_GATEWAY")
        run nmcli connection add type ethernet ifname "$iface" con-name sentinel-hostonly \
            ipv4.method manual ipv4.addresses "$SERVER_CIDR" "${routes[@]}" ipv6.method ignore \
            connection.autoconnect-priority 100
        run nmcli connection up sentinel-hostonly
    else
        local route_lines=""
        [ "$HOTSPOT_NET" != none ] && route_lines="      routes: [{to: ${HOTSPOT_NET}, via: ${HOST_GATEWAY}}]"
        put_file /etc/netplan/60-sentinel.yaml 600 root root <<EOF
network:
  version: 2
  ethernets:
    ${iface}:
      dhcp4: false
      addresses: [${SERVER_CIDR}]
${route_lines}
EOF
        run netplan apply
    fi
    note "$iface -> $SERVER_CIDR"
    # Phones on the Windows laptop's hotspot reach this server through the Windows host (it forwards between the
    # hotspot and the host-only network once scripts/windows/hotspot-dns.ps1 is on); answers go back the same way.
    [ "$HOTSPOT_NET" != none ] && note "route $HOTSPOT_NET via $HOST_GATEWAY (laptop hotspot clients)"
    return 0
}

create_user() {
    say "Service user 'sentinel' (member of group bind)"
    if id sentinel >/dev/null 2>&1; then
        note "already exists"
    else
        run useradd --system --home-dir "$APP_DIR" --shell /usr/sbin/nologin sentinel
    fi
    run usermod -aG bind sentinel
}

copy_project() {
    say "Sentinel in $APP_DIR"
    run mkdir -p "$APP_DIR"
    # --chown/--chmod: the shared folder's root:vboxsf 0770 modes would hide the code from sentinel; applied
    # while copying (not chown -R afterwards) so instance/ keeps the service user's database on a re-run
    run rsync -a --delete --chown=root:root --chmod=D0755,F0644 --exclude .venv --exclude instance \
        --exclude __pycache__ --exclude .vendor-tmp --exclude .pytest_cache --exclude .coverage --exclude '*.pyc' \
        "$SOURCE_DIR/" "$APP_DIR/"
    run install -d -m 0700 -o sentinel -g sentinel "$APP_DIR/instance"
    if [ ! -x "$APP_DIR/.venv/bin/python" ]; then
        run python3 -m venv "$APP_DIR/.venv"
    fi
    run "$APP_DIR/.venv/bin/pip" install --quiet --disable-pip-version-check -r "$APP_DIR/requirements.txt"
}

make_directories() {
    say "Directories shared by Sentinel and named"
    run install -d -m 2750 -o sentinel -g bind "$CONF_DIR"
    run install -d -m 2775 -o bind -g bind "$ZONE_DIR"
    run install -d -m 2770 -o bind -g bind "$KEY_DIR"
    run install -d -m 2750 -o bind -g bind "$LOG_DIR"
    run install -d -m 0755 -o root -g root /etc/sentinel
}

write_settings() {
    say "Service settings ($ENV_FILE) and /usr/local/bin/dnsctl"
    if [ -f "$ENV_FILE" ]; then
        note "keeping the existing $ENV_FILE"
    else
        put_file "$ENV_FILE" 640 root sentinel <"$SOURCE_DIR/deploy/sentinel.env"
    fi
    put_file /usr/local/bin/dnsctl 755 root root <"$SOURCE_DIR/deploy/dnsctl"
}

configure_bind() {
    say "BIND includes Sentinel's configuration"
    local name
    for name in options local default-zones; do
        if [ -f "/etc/bind/named.conf.$name" ] && [ ! -f "/etc/bind/named.conf.$name.orig" ]; then
            run cp -p "/etc/bind/named.conf.$name" "/etc/bind/named.conf.$name.orig"
        fi
    done
    printf 'include "%s/options.conf";\n' "$CONF_DIR" | put_file /etc/bind/named.conf.options 644 root bind
    printf 'include "%s/zones.conf";\n' "$CONF_DIR" | put_file /etc/bind/named.conf.local 644 root bind
    # Per-device rules put every zone into views, and BIND then refuses zones outside a view. Ubuntu's
    # localhost/127/0/255 zones are not needed: BIND answers those reverse names with its built-in empty zones.
    printf '// Disabled by Sentinel DNS (per-device rules use views); the original is named.conf.default-zones.orig\n' \
        | put_file /etc/bind/named.conf.default-zones 644 root bind
}

apparmor_override() {
    local local_file=/etc/apparmor.d/local/usr.sbin.named
    if [ -f "$local_file" ] && grep -q "Sentinel DNS" "$local_file"; then
        note "AppArmor override already present"
        return 0
    fi
    if [ "$DRY_RUN" = 1 ]; then
        note "[dry-run] append deploy/apparmor/sentinel-named to $local_file and reload the named profile"
        return 0
    fi
    mkdir -p "$(dirname "$local_file")"
    cat "$SOURCE_DIR/deploy/apparmor/sentinel-named" >>"$local_file"
    if [ -r /sys/module/apparmor/parameters/enabled ] && grep -q Y /sys/module/apparmor/parameters/enabled \
        && [ -f /etc/apparmor.d/usr.sbin.named ]; then
        apparmor_parser -r /etc/apparmor.d/usr.sbin.named
    fi
}

restore_bind_config() {
    local name
    for name in options local default-zones; do
        if [ -f "/etc/bind/named.conf.$name.orig" ]; then
            cp -p "/etc/bind/named.conf.$name.orig" "/etc/bind/named.conf.$name"
        fi
    done
}

generate_bind_files() {
    say "Sentinel writes BIND's configuration, zones and response-policy zone"
    if ! run /usr/local/bin/dnsctl sync --no-reload; then
        restore_bind_config
        die "dnsctl sync failed - the original named.conf.options/local were restored"
    fi
    [ "$DRY_RUN" = 1 ] && { note "[dry-run] named-checkconf -z, then restart named"; return 0; }
    if ! named-checkconf -z /etc/bind/named.conf; then
        restore_bind_config
        die "named-checkconf rejected the configuration - the original named.conf.options/local were restored"
    fi
    run systemctl enable named
    run systemctl restart named
}

sync_threat_feeds() {
    say "Real threat feeds for the firewall (StevenBlack, Phishing Army, URLhaus, EasyPrivacy, NoCoin)"
    if [ "$DRY_RUN" = 1 ]; then
        note "[dry-run] /usr/local/bin/dnsctl blocklist update"
        return 0
    fi
    if ! /usr/local/bin/dnsctl blocklist update; then
        note "Could not download the threat feeds (no Internet?) - run 'sudo dnsctl blocklist update' later"
    fi
}

install_service() {
    say "Dashboard service (sentinel.service) and the 6-hourly feed refresh (sentinel-feeds.timer)"
    local unit
    for unit in sentinel.service sentinel-feeds.service sentinel-feeds.timer; do
        put_file "/etc/systemd/system/$unit" 644 root root <"$SOURCE_DIR/deploy/systemd/$unit"
    done
    run systemctl daemon-reload
    run systemctl enable sentinel sentinel-feeds.timer
    run systemctl restart sentinel
    run systemctl restart sentinel-feeds.timer
}

configure_https() {
    local address=${SERVER_CIDR%/*}
    say "HTTPS: nginx with a self-signed certificate for $address"
    run install -d -m 0750 -o root -g root "$TLS_DIR"
    if [ ! -f "$TLS_DIR/sentinel.crt" ]; then
        run openssl req -x509 -newkey rsa:2048 -nodes -days 825 -subj "/CN=sentinel.lab.local" \
            -addext "subjectAltName=DNS:sentinel.lab.local,IP:$address" \
            -keyout "$TLS_DIR/sentinel.key" -out "$TLS_DIR/sentinel.crt"
        run chmod 600 "$TLS_DIR/sentinel.key"
    fi
    put_file /etc/nginx/sites-available/sentinel 644 root root <"$SOURCE_DIR/deploy/nginx/sentinel.conf"
    run ln -sf /etc/nginx/sites-available/sentinel /etc/nginx/sites-enabled/sentinel
    run rm -f /etc/nginx/sites-enabled/default
    run nginx -t
    run systemctl enable nginx
    run systemctl restart nginx
}

wait_for_dashboard() {
    say "Waiting for the dashboard"
    [ "$DRY_RUN" = 1 ] && return 0
    local _
    for _ in $(seq 1 60); do
        if curl -fsk -o /dev/null https://127.0.0.1/login; then
            note "it answers"
            return 0
        fi
        sleep 1
    done
    note "No answer yet - check: journalctl -u sentinel -n 50"
}

summary() {
    local address=${SERVER_CIDR%/*} credentials="$APP_DIR/instance/initial_admin_password.txt"
    say "Done"
    note "Dashboard : https://$address  (self-signed certificate - accept the browser warning once)"
    note "DNS server: $address  (set it as the DNS server of a lab client)"
    note "Terminal  : dnsctl status | dnsctl test www.lab.local | dnsctl --help"
    note "Quick test: dig @127.0.0.1 www.lab.local   and   dig @127.0.0.1 amiprotected.it (blocked by the phishing feed)"
    if [ -f "$credentials" ]; then
        note ""
        note "First sign-in (you must choose a new password; the file is deleted afterwards):"
        sed 's/^/        /' "$credentials"
    fi
}

main() {
    parse_args "$@"
    check_system
    if [ "$DRY_RUN" = 0 ]; then
        exec > >(tee -a "$INSTALL_LOG") 2>&1
    fi
    install_packages
    configure_network
    create_user
    copy_project
    make_directories
    write_settings
    configure_bind
    apparmor_override
    generate_bind_files
    sync_threat_feeds
    install_service
    configure_https
    wait_for_dashboard
    summary
    if [ "$SKIP_MEASURE" = 0 ]; then
        run bash "$APP_DIR/scripts/measure.sh" --ip "${SERVER_CIDR%/*}" || note "Some measurements failed - see docs/results"
    fi
}

main "$@"
