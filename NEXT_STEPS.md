# Sentinel DNS — Next Steps

_Last updated: 2026-12-11 · Showcase: 23 Dec 2026_

## Where things stand

- **Server:** VirtualBox VM `CSE324-Ubuntu` (Ubuntu 24.04), host-only address **192.168.56.10**.
  Dashboard: https://192.168.56.10 (self-signed certificate: accept the browser warning once).
  Installed with `sudo bash /media/sf_sentinel/scripts/vm/bootstrap.sh` (SSH for the Windows host only, then
  `install.sh`). The old WSL copy is no longer used.
- **This PC:** guard and tray switch from `scripts\windows\sentinel-dns.ps1`, pointing at 192.168.56.10.
  The switch is **OFF** (normal DNS). Tray shield → ON sends this PC's DNS to Sentinel, only while Sentinel answers.
- **Tests (2026-12-12, on the VM):** measure.sh 20/20 (`docs/results/results-20261212-1442.md`), live HTTPS check
  16/16 (sign-in, Devices list, device page apps/activity/blocking, protection OFF/ON against real BIND).
  named, sentinel and nginx active; AppArmor enforces named. Full test suite passes on Windows.
- **Recursion ACL on the VM:** 192.168.56.0/24 and 192.168.137.0/24 (`dnsctl acl`). A fresh install still starts
  with every private network allowed, so run that command after installing on a new VM (otherwise T8 fails).
- All work is on branch `feature/details-window-and-cleanup` (not pushed).

## Done on 2026-12-11

- **Devices page** (`/devices`): every device that used Sentinel, with name, IP, active now (last 5 minutes),
  lookups, blocked, threats, sites, most blocked and last seen. Search; 24 hours / 7 days.
- **Device page** (`/devices/<ip>`), opened by clicking a device:
  - apps and estimated time online (lookups no more than 5 minutes apart count as one stretch; labelled an estimate);
  - traffic chart, top sites, blocked categories, most blocked domains;
  - live activity: every lookup, newest first, with search, allowed/blocked filter, filter by app, older lookups;
  - admin controls: cut the device off the Internet or give it back, block or allow a service for this device only,
    remove its rules, rename it.
- **PROTECTION switch** in the top bar of every page (admins switch it; viewers only see it). OFF = nothing is
  blocked for any device, lookups are still logged and lab names still answer; a red banner stays on every page
  until it is ON again. Terminal: `dnsctl protection on|off`.
- `dnsctl acl` shows or sets the networks allowed to resolve Internet names.
- Windows installer stops old guard copies before installing; the tray starts as the signed-in user.

## Feature plan

1. **Reports page** (click a dashboard card → full report): not built. The Threats page (blocked lookups) and the
   device pages (every lookup of a device) cover most of it. Decide: build or drop.
2. **Device page**: done.
3. **Blocklist category lists** ("View list" on the Firewall page): done.
4. **Search on the Domains page**: done.

## Per-device view with the laptop hotspot (phone test still to do)

Windows Mobile Hotspot gives phones 192.168.137.x addresses and answers their DNS itself, so by default every phone
shows up as the PC. To see each phone separately:

1. Turn on Mobile Hotspot and join it with the phone.
2. Run `scripts\windows\hotspot-dns.ps1 on` (asks for admin). It only turns on IP forwarding on the hotspot and
   host-only adapters, and remembers the old values; `hotspot-dns.ps1 off` puts them back. No DNS or NRPT change.
   **Not run yet: needs your OK.**
3. On the phone, set DNS by hand to 192.168.56.10:
   - iPhone: Settings → Wi-Fi → (i) → Configure DNS → Manual.
   - Android: Private DNS Off; Wi-Fi → network → IP settings Static, DNS 1 = 192.168.56.10.
4. The VM already sends answers for 192.168.137.0/24 back through the PC (192.168.56.1), and its ACL allows that network.
5. The phone then appears on **Devices** as 192.168.137.x; click it for its own page.

## Open decisions

- [ ] OK to run `hotspot-dns.ps1 on` for the phone test?
- [ ] Reports page: build or drop?
- [ ] Push the branch and open a pull request to `main`?

## Later (future work in the proposal, not for the showcase)

Reels-only blocking, companion app, Tailscale for phones on mobile data, AI/ML, chatbot, Raspberry Pi.
For a whole home or lab network: router DHCP hands out Sentinel as DNS, and the router blocks outgoing port 53/853
from everything except Sentinel.

## Known limits (say these in the showcase)

- DNS filtering sees domain names, not page content or data volume. "Time online" is an estimate from lookups.
- Encrypted DNS (browser "Secure DNS", Android Private DNS with a provider), VPNs and manual DNS bypass it
  unless the router blocks them.
- YouTube/Facebook/Instagram ads can't be blocked by DNS without blocking the service.
- On the laptop hotspot, a phone shows up separately only if its DNS is set to 192.168.56.10 by hand.
