"""Server-rendered page shells. Each page loads its live data from the JSON API."""
from __future__ import annotations

import ipaddress
from collections.abc import Callable

from flask import Blueprint, abort, redirect, render_template, url_for

from dnscore.repositories import settings

from .auth import current_user, login_required
from .state import get_db

bp = Blueprint("views", __name__)

# key, path, page title, sidebar label, icon
PAGES = (
    ("dashboard", "/", "DNS FIREWALL DASHBOARD", "Dashboard", "chart-column"),
    ("devices", "/devices", "DEVICES ON THE NETWORK", "Devices", "monitor-smartphone"),
    ("policies", "/policies", "DNS FIREWALL", "Firewall", "shield"),
    ("threats", "/threats", "THREAT LOG", "Threats", "triangle-alert"),
    ("domains", "/domains", "DOMAIN RECORDS", "Domains", "globe"),
    ("query", "/query", "QUERY TESTER", "Query Tester", "scan-search"),
    ("settings", "/settings", "SYSTEM SETTINGS", "Settings", "settings"),
    ("help", "/help", "HELP & DOCUMENTATION", "Help", "circle-help"),
)
HIDDEN = frozenset({"help"})  # reachable from the "?" link in the sidebar footer, not the menu
NAV = tuple({"key": key, "path": path, "label": label, "icon": icon}
            for key, path, _, label, icon in PAGES if key not in HIDDEN)
MERGED = {"/analytics": "/", "/users": "/devices"}  # pages folded into others; old links still work


def _render(key: str, title: str, *, nav_key: str | None = None, **extra):
    user = current_user()
    if user.must_change_password and key != "settings":
        return redirect(url_for("views.settings", setup=1))  # first run: choose a real password
    return render_template(f"pages/{key}.html", page=key, nav_key=nav_key or key, title=title, nav=NAV, user=user,
                           protection=settings.protection(get_db()), **extra)


def _page_view(key: str, title: str) -> Callable:
    @login_required
    def view():
        return _render(key, title)

    view.__name__ = f"{key}_page"
    return view


for _key, _path, _title, _label, _icon in PAGES:
    bp.add_url_rule(_path, _key, _page_view(_key, _title))


@bp.get("/devices/<address>")
@login_required
def device(address: str):
    """One device's own page: live activity, apps, sites, blocked lookups and its controls."""
    try:
        ip = str(ipaddress.ip_address(address))
    except ValueError:
        abort(404)
    return _render("device", "DEVICE", nav_key="devices", device_ip=ip)


for _old, _new in MERGED.items():
    bp.add_url_rule(_old, _old.strip("/"), lambda _new=_new: redirect(_new))
