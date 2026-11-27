# Deploying Sentinel DNS on the VirtualBox VM

Result: an Ubuntu 24.04 VM at **192.168.56.10** on VirtualBox's host-only network running BIND 9
(authoritative for `lab.local` and `56.168.192.in-addr.arpa`, DNSSEC-signed, recursive for the lab
with a response-policy-zone firewall), managed by the Sentinel dashboard (`https://192.168.56.10`) and
by `dnsctl` in the VM's terminal.

## 1. Prepare the VM (Windows, VM powered off)

```powershell
powershell -ExecutionPolicy Bypass -File scripts\vm\setup-vm.ps1 -Start
```

It gives the VM 2 vCPUs, a second network adapter on the *VirtualBox Host-Only Ethernet Adapter*
(192.168.56.0/24; adapter 1 stays NAT for internet access) and the shared folder `sentinel` → this
project, mounted at `/media/sf_sentinel`. Add `-DryRun` to only print the VirtualBox commands.

## 2. Install (inside the VM)

```bash
sudo bash /media/sf_sentinel/scripts/install.sh
```

The installer (safe to run again; `--dry-run` prints every change instead of making it):

1. installs `bind9`, `bind9-utils`, `bind9-dnsutils`, `dnsperf`, `nginx`, Python;
2. gives the host-only adapter the static address 192.168.56.10/24 (NetworkManager or netplan);
3. creates the service user `sentinel` (in group `bind`) and installs the app to `/opt/sentinel`;
4. creates `/etc/bind/sentinel` (Sentinel's named.conf includes), `/var/lib/bind/sentinel` (zones),
   `/var/lib/bind/keys` (DNSSEC keys) and `/var/log/named` (query log);
5. points `named.conf.options` / `named.conf.local` at Sentinel's includes (originals kept as `*.orig`);
6. lets Sentinel write every BIND file (`dnsctl sync --no-reload`), checks them with `named-checkconf -z`
   (restores the original includes if either step fails) and restarts named;
7. downloads the real threat feeds (StevenBlack, Phishing Army, URLhaus, EasyPrivacy, NoCoin: about
   340,000 names) into the firewall, and installs `sentinel-feeds.timer`, which refreshes them every 6 hours;
8. starts `sentinel.service` (waitress on 127.0.0.1:8080) behind nginx on HTTPS with a self-signed
   certificate;
9. prints the dashboard address and the **first admin password**, then runs `scripts/measure.sh`.

Everything it prints is also in `/var/log/sentinel-install.log`.

## 3. Use it

* Dashboard: `https://192.168.56.10` from Windows (accept the self-signed certificate once). The first
  sign-in asks for a new password.
* Quick test from Windows (PowerShell): `Resolve-DnsName www.lab.local -Server 192.168.56.10` answers
  192.168.56.20; `Resolve-DnsName amiprotected.it -Server 192.168.56.10` is blocked (NXDOMAIN; a harmless
  test domain the Phishing Army feed lists on purpose). Both
  appear in the dashboard's query log within a few seconds.
* A real client: another VM on the host-only network with DNS server `192.168.56.10`.
* Terminal (in the VM): `dnsctl status`, `dnsctl record add A printer2 192.168.56.41`,
  `dnsctl block add bad.example.com --category malware`, `dnsctl test www.lab.local`, `dnsctl logs --follow`.

## 4. Measurements

`sudo bash /opt/sentinel/scripts/measure.sh` runs the test plan (every record type, reverse lookup,
DNSSEC signatures + KSK/ZSK + validation, RPZ blocking and its log line, REFUSED outside the ACL, cache
benefit, a 10-second `dnsperf` load test, the dashboard and `dnsctl check`). It writes
`docs/results/results-<time>.md` and copies it to the shared folder, so it appears in the Windows project.

From a LAN client (e.g. the Windows host, in the project folder):
`python scripts/client_latency.py --rounds 300 --pause 0.06` measures answer latency per kind of query
(local zone, reverse, cached, DNSSEC-validated, blocked) and writes `docs/results/client-latency-<time>.md`.
Without `--pause`, each name is asked about 50 times a second, so BIND's response rate limiting
(20 identical answers per second per client network) withholds a few answers - that is the protection
against amplification attacks working, not a fault.

## 5. Troubleshooting

| Symptom | Check |
|---------|-------|
| `No host-only adapter found` | The VM was running when `setup-vm.ps1` ran: shut it down, run it again |
| `/media/sf_sentinel` missing | Guest Additions: `sudo apt install virtualbox-guest-utils`, reboot (or `sudo mount -t vboxsf sentinel /media/sf_sentinel`) |
| named does not start | `sudo named-checkconf -z`, `journalctl -u named -n 50` |
| named cannot write a file | AppArmor: `sudo dmesg` lines with `DENIED`; the installer extends `/etc/apparmor.d/local/usr.sbin.named` |
| Dashboard shows 502 | `systemctl status sentinel`, `journalctl -u sentinel -n 50` |
| *The change is saved, but 'rndc …' failed* | named is stopped: `sudo systemctl start named` (the files are already updated) |
| Undo the BIND wiring | `sudo cp /etc/bind/named.conf.options.orig /etc/bind/named.conf.options` (same for `.local`), restart named |
