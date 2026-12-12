"""Deployment files: the VM installer, the measurement script, service/proxy/AppArmor files and the VM setup."""
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS, DEPLOY = ROOT / "scripts", ROOT / "deploy"


def text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def function_body(script: str, name: str) -> str:
    return script.split(f"{name}() {{", 1)[1].split("\n}\n", 1)[0]


def test_unix_line_endings_for_everything_that_runs_in_the_vm():
    for path in [SCRIPTS / "install.sh", SCRIPTS / "measure.sh", *DEPLOY.rglob("*")]:
        if path.is_file():
            assert b"\r\n" not in path.read_bytes(), path


def test_installer_wires_bind_to_sentinel():
    script = text(SCRIPTS / "install.sh")
    assert 'include "%s/options.conf"' in script and 'include "%s/zones.conf"' in script
    for mode, folder in (("2750", "CONF_DIR"), ("2775", "ZONE_DIR"), ("2770", "KEY_DIR"), ("2750", "LOG_DIR")):
        assert f"-m {mode}" in script and f'"${folder}"' in script
    assert "named-checkconf -z" in script and "--dry-run" in script
    assert "wait_for_package_manager" in function_body(script, "install_packages")
    assert script.count("DPkg::Lock::Timeout") == 2


def test_installer_downloads_the_real_threat_feeds_and_keeps_them_fresh():
    script = text(SCRIPTS / "install.sh")
    assert "dnsctl blocklist update" in function_body(script, "sync_threat_feeds")
    assert script.index("\n    generate_bind_files\n") < script.index("\n    sync_threat_feeds\n")
    timer = text(DEPLOY / "systemd" / "sentinel-feeds.timer")
    assert "OnCalendar=" in timer and "Persistent=true" in timer
    job = text(DEPLOY / "systemd" / "sentinel-feeds.service")
    for fragment in ("Type=oneshot", "User=sentinel", "-m cli.dnsctl blocklist update", "ProtectSystem=strict"):
        assert fragment in job, fragment
    assert "sentinel-feeds.timer" in function_body(script, "install_service")


def test_installer_restores_bind_config_when_generation_or_check_fails():
    body = function_body(text(SCRIPTS / "install.sh"), "generate_bind_files")
    assert "dnsctl sync --no-reload" in body
    assert body.count("restore_bind_config") == 2


def test_reinstall_keeps_the_service_users_data():
    script = text(SCRIPTS / "install.sh")
    # a recursive chown of /opt/sentinel would hand instance/ (database, secret key) to root on a re-run
    assert not re.search(r"^\s*(run )?(chown|chmod) -R", script, re.MULTILINE)
    assert "--chown=root:root" in script and "--exclude instance" in script and "--exclude .venv" in script


def test_service_settings_contain_no_secrets():
    lines = [line for line in text(DEPLOY / "sentinel.env").splitlines() if line and not line.startswith("#")]
    env = dict(line.split("=", 1) for line in lines)
    assert env["SENTINEL_MODE"] == "bind" and env["SENTINEL_SECURE_COOKIES"] == "true"
    assert env["SENTINEL_TRUSTED_PROXY"] == "127.0.0.1" and env["SENTINEL_HOST"] == "127.0.0.1"
    assert not any("SECRET" in key or "PASSWORD" in key for key in env)


def test_service_unit_is_hardened():
    unit = text(DEPLOY / "systemd" / "sentinel.service")
    for fragment in ("User=sentinel", "EnvironmentFile=/etc/sentinel/sentinel.env", "ProtectSystem=strict",
                     "ReadWritePaths=/opt/sentinel/instance /etc/bind/sentinel /var/lib/bind/sentinel",
                     "NoNewPrivileges=true", "CapabilityBoundingSet="):
        assert fragment in unit, fragment


def test_https_proxy_forwards_the_real_client_address():
    site = text(DEPLOY / "nginx" / "sentinel.conf")
    assert re.search(r"proxy_pass\s+http://127\.0\.0\.1:8080;", site)
    assert "X-Forwarded-For $proxy_add_x_forwarded_for" in site and "X-Forwarded-Proto $scheme" in site
    assert "return 301 https://" in site and "client_max_body_size 128k" in site
    feeds = site.split("location = /api/policies/sync {")[1].split("}")[0]  # downloading the feeds takes a while
    assert "proxy_read_timeout 300s" in feeds and "X-Forwarded-For $proxy_add_x_forwarded_for" in feeds
    # a category switch rewrites the ~500,000-name feeds zone: more than the general 30 s (it was a 504)
    changes = site.split("location ~ ^/api/(policies/|settings$|dnssec/sign$) {")[1].split("}")[0]
    assert "proxy_read_timeout 300s" in changes and "X-Forwarded-For $proxy_add_x_forwarded_for" in changes


def test_measurements_cover_the_design_test_plan():
    script = text(SCRIPTS / "measure.sh")
    for fragment in ("www.lab.local A", "AAAA", "CNAME", "lab.local MX", "lab.local TXT", "lab.local NS",
                     "lab.local SOA", "-x 192.168.56.20", "+dnssec", "DNSKEY", "status: NXDOMAIN", "rpz QNAME",
                     "amiprotected.it",
                     "status: REFUSED", "Query time", "dnsperf", "dnsctl check", "https://"):
        assert fragment in script, fragment


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash is not available")
@pytest.mark.parametrize("name", ["install.sh", "measure.sh", "vm/bootstrap.sh"])
def test_shell_scripts_parse(name):
    # bytes on stdin: works with any bash (on Windows Git Bash or the WSL launcher) and keeps the LF endings
    result = subprocess.run(["bash", "-n"], input=(SCRIPTS / name).read_bytes(), capture_output=True, check=False)
    assert result.returncode == 0, result.stderr.decode(errors="replace")


@pytest.mark.skipif(sys.platform != "win32", reason="Windows PowerShell only")
@pytest.mark.parametrize("name", ["vm/setup-vm.ps1", "windows/sentinel-dns.ps1", "windows/hotspot-dns.ps1"])
def test_powershell_scripts_parse(name):
    script = SCRIPTS / name
    command = (f"$e = $null; [System.Management.Automation.Language.Parser]::ParseFile('{script}', [ref]$null, "
               "[ref]$e) | Out-Null; $e.Count")
    result = subprocess.run(["powershell", "-NoProfile", "-Command", command], capture_output=True, text=True,
                            check=False)
    assert result.stdout.strip() == "0", result.stdout + result.stderr


def test_windows_dns_rule_is_only_kept_while_sentinel_answers():
    script = text(SCRIPTS / "windows" / "sentinel-dns.ps1")
    # Windows PowerShell 5.1 reads a script without a BOM in the ANSI code page
    assert script.isascii()
    # the rule only goes to the real Sentinel: some networks answer every DNS packet themselves
    assert "-Type SOA" in script and "DNS_ERROR_RCODE_NAME_ERROR" in script
    # a stopped Sentinel (WSL idle, shutdown, crash) never leaves the PC without DNS
    guard = script.split("function Invoke-Guard", 1)[1].split("\nfunction ", 1)[0]
    assert "Test-WslRunning" in guard and "Remove-SentinelRule" in guard.split("finally", 1)[1]
    assert "New-ScheduledTaskTrigger -AtStartup" in script and "'reset'" in script
    # the copy that runs with administrator rights lives in a folder only administrators can change
    assert "/inheritance:r" in script


def test_windows_switch_is_off_by_default_and_needs_no_admin():
    script = text(SCRIPTS / "windows" / "sentinel-dns.ps1")
    guard = script.split("function Invoke-Guard", 1)[1].split("\nfunction ", 1)[0]
    # the guard only adds the rule while the switch is on; a missing switch file means off
    assert guard.index("Test-SwitchOn") < guard.index("Set-SentinelRule")
    assert "function Test-SwitchOn { return (Test-Path -LiteralPath $SwitchFile) }" in script
    assert "$env:LOCALAPPDATA" in script  # the user's own profile: on/off without administrator rights
    dispatch = script.split("if ($Action -in @('on', 'off'))", 1)[1]
    assert dispatch.index("exit 0") < dispatch.index("Invoke-Elevated")
    # a tray icon at logon shows the state
    assert "'Startup'" in script and "NotifyIcon" in script
    # a reinstall replaces the running guard (its task refuses a second copy, so the old code would keep
    # running) and starts the icon with the user's own rights, not the installer's
    install = script.split("function Install-Guard", 1)[1].split("\nfunction ", 1)[0]
    assert install.index("Stop-OldCopies") < install.index("Register-ScheduledTask")
    assert "Stop-ScheduledTask" in script.split("function Stop-OldCopies", 1)[1].split("\nfunction ", 1)[0]
    assert "Start-TrayAsUser" in install and "explorer.exe" in script


def test_hotspot_helper_only_undoes_what_it_changed():
    script = text(SCRIPTS / "windows" / "hotspot-dns.ps1")
    assert script.isascii()
    # "off" restores the states "on" found, so it never turns off forwarding the Windows hotspot set up itself
    enable = script.split("function Enable-Forwarding", 1)[1].split("\nfunction ", 1)[0]
    assert enable.index("$StateFile") < enable.index("Set-NetIPInterface")
    assert "-Forwarding $state" in script.split("function Restore-Forwarding", 1)[1]
    # the VM answers hotspot clients through the Windows host
    installer = text(SCRIPTS / "install.sh")
    assert "HOTSPOT_NET=192.168.137.0/24" in installer and 'ipv4.routes "$HOTSPOT_NET $HOST_GATEWAY"' in installer


def test_vm_bootstrap_limits_the_ssh_key_to_the_windows_host():
    script = text(SCRIPTS / "vm" / "bootstrap.sh")
    assert 'from="%s"' in script and "HOST_ADDRESS=192.168.56.1" in script
    assert script.rstrip().endswith('exec bash "$PROJECT/scripts/install.sh" "$@"')
