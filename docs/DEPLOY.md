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

**Without the VM (WSL 2 on Windows, Ubuntu 24.04 with systemd):** there is no host-only adapter, so skip
step 2 and serve on the loopback address:

```bash
sudo bash /mnt/d/DNS/sentinel-dns/scripts/install.sh --no-network --ip 127.0.0.1/8 --skip-measure
```

The dashboard is then `https://localhost` from Windows, and only programs inside WSL can use the DNS
server (127.0.0.1). Two differences from the VM:

* WSL stops an idle distribution shortly after its last terminal closes, which stops named and the
  dashboard with it. Keep an Ubuntu terminal open, or raise WSL's idle timeouts in `%UserProfile%\.wslconfig`.
* WSL's default kernel starts with AppArmor off, so the named profile the installer extends is not
  enforced there (`cat /sys/module/apparmor/parameters/enabled` prints `N`). Use the VM when the
  hardening matters.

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

### This Windows PC uses Sentinel only while it runs

Never point Windows at Sentinel with a fixed DNS setting or NRPT rule. When Sentinel is not there (WSL
stops when idle, the VM is off, the PC was shut down), every network then shows "connected, no internet".
Networks whose router or ISP answers all DNS itself hide the fault, so it seems to hit only some networks.

`powershell -ExecutionPolicy Bypass -File scripts\windows\sentinel-dns.ps1 install` (asks for administrator
rights once) installs a guard instead:

* While Sentinel runs and answers for its own zone (`lab.local`), every lookup on this PC goes to it.
* When Sentinel stops, or cannot reach the internet on the current network, the PC is back on the
  network's own DNS within seconds. A startup task removes the rule, so the PC always starts normally.
* Sentinel in WSL is found automatically (its address changes on every WSL start). For a VM or
  Raspberry Pi: `... install -Server 192.168.56.10`.
* `... status` shows the current state and the guard's last events. `... uninstall` removes everything.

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
