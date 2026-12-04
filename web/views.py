"""Server-rendered page shells. Each page loads its live data from the JSON API."""
from __future__ import annotations

from collections.abc import Callable

from flask import Blueprint, redirect, render_template, url_for

from .auth import current_user, login_required

bp = Blueprint("views", __name__)

# key, path, page title, sidebar label, icon
PAGES = (
    ("dashboard", "/", "DNS FIREWALL DASHBOARD", "Dashboard", "chart-column"),
    ("policies", "/policies", "SECURITY POLICIES", "Policies", "shield"),
    ("analytics", "/analytics", "TRAFFIC ANALYTICS", "Analytics", "activity"),
    ("threats", "/threats", "THREAT LOG", "Threats", "triangle-alert"),
    ("domains", "/domains", "DOMAIN RECORDS", "Domains", "globe"),
    ("query", "/query", "QUERY TESTER", "Query Tester", "scan-search"),
    ("users", "/users", "USERS & TRAFFIC", "Users", "users"),
    ("settings", "/settings", "SYSTEM SETTINGS", "Settings", "settings"),
    ("help", "/help", "HELP & DOCUMENTATION", "Help", "circle-help"),
)
NAV = tuple({"key": key, "path": path, "label": label, "icon": icon} for key, path, _, label, icon in PAGES)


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
