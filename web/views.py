"""Server-rendered page shells. Each page loads its live data from the JSON API."""
from __future__ import annotations

from collections.abc import Callable

from flask import Blueprint, redirect, render_template, url_for

from .auth import current_user, login_required

bp = Blueprint("views", __name__)

# key, path, page title, sidebar label, icon
PAGES = (
    ("dashboard", "/", "DNS FIREWALL DASHBOARD", "Dashboard", "chart-column"),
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
MERGED = {"/analytics": "/", "/users": "/"}  # pages folded into the dashboard; old links still work


def _page_view(key: str, title: str) -> Callable:
    @login_required
    def view():
        user = current_user()
        if user.must_change_password and key != "settings":
            return redirect(url_for("views.settings", setup=1))  # first run: choose a real password
        return render_template(f"pages/{key}.html", page=key, title=title, nav=NAV, user=user)

    view.__name__ = f"{key}_page"
    return view


for _key, _path, _title, _label, _icon in PAGES:
    bp.add_url_rule(_path, _key, _page_view(_key, _title))


for _old, _new in MERGED.items():
    bp.add_url_rule(_old, _old.strip("/"), lambda _new=_new: redirect(_new))
