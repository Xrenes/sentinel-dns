#!/usr/bin/env bash
# First start of the lab VM: let the Windows host manage this server over SSH, then install Sentinel DNS.
# Run once inside the VM (it asks for your password):
#
#     sudo bash /media/sf_sentinel/scripts/vm/bootstrap.sh
#
# The SSH key is the public key in instance/vm-access.pub of the shared project folder (made on Windows with
# ssh-keygen). It is accepted for root and only from 192.168.56.1, the Windows host on the host-only network.
# Take it back with:  sudo sed -i '/sentinel-vm-access/d' /root/.ssh/authorized_keys
# Any options are passed on to scripts/install.sh (see install.sh --help).
set -euo pipefail

PROJECT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
KEY_FILE="$PROJECT/instance/vm-access.pub"
HOST_ADDRESS=192.168.56.1
MARK=sentinel-vm-access

[ "$(id -u)" -eq 0 ] || { echo "Run it with sudo: sudo bash $0" >&2; exit 1; }
[ -s "$KEY_FILE" ] || { echo "No key in $KEY_FILE: create it on Windows first" >&2; exit 1; }
KEY=$(awk 'NF >= 2 && $1 ~ /^ssh-/ {print $1, $2; exit}' "$KEY_FILE")
[ -n "$KEY" ] || { echo "$KEY_FILE does not hold an SSH public key" >&2; exit 1; }

echo "==> SSH server, for the Windows host only"
waited=0
while fuser /var/lib/dpkg/lock-frontend /var/lib/dpkg/lock /var/lib/apt/lists/lock >/dev/null 2>&1; do
    [ "$waited" = 0 ] && echo "    Ubuntu's automatic updates are running - waiting for them to finish (do not close this window)"
    [ $((waited % 60)) = 0 ] && [ "$waited" -gt 0 ] && echo "    still waiting ($((waited / 60)) min)"
    [ "$waited" -ge 2700 ] && { echo "apt is still busy after 45 minutes - run this again later" >&2; exit 1; }
    sleep 5
    waited=$((waited + 5))
done
apt-get -o DPkg::Lock::Timeout=600 update -qq
DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=600 install -y -qq openssh-server
install -d -m 700 /root/.ssh
touch /root/.ssh/authorized_keys
chmod 600 /root/.ssh/authorized_keys
sed -i "/$MARK/d" /root/.ssh/authorized_keys
printf 'from="%s" %s %s\n' "$HOST_ADDRESS" "$KEY" "$MARK" >>/root/.ssh/authorized_keys
systemctl enable --now ssh

echo "==> Sentinel DNS"
exec bash "$PROJECT/scripts/install.sh" "$@"
