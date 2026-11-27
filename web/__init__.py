"""Flask application factory for the Sentinel DNS web dashboard."""
from __future__ import annotations

import logging
import random
from collections.abc import Callable
from datetime import timedelta
from pathlib import Path

from flask import Flask, jsonify, render_template, request, url_for

from dnscore import APP_NAME, __version__, db
from dnscore.bind.logs import BindLogIngestor
from dnscore.bind.sync import BindSync
from dnscore.config import Config, load_config, write_private_file
from dnscore.demo.simulator import TrafficSimulator, backfill
from dnscore.passwords import INITIAL_PASSWORD_FILE
from dnscore.services.bootstrap import bootstrap, ensure_admin
from dnscore.services.maintenance import MaintenanceWorker
from dnscore.timeutil import now_ts

from . import api, auth, security, views
from .state import AppState, close_db

logger = logging.getLogger(__name__)
STATIC_DIR = Path(__file__).with_name("static")


def _save_generated_password(cfg: Config, password: str) -> None:
    """Store a generated first-run password owner-readable only (never in logs) and point to it."""
    target = cfg.db_path.parent / INITIAL_PASSWORD_FILE
    target.unlink(missing_ok=True)  # stale file from an earlier database
    write_private_file(target, f"username: admin\npassword: {password}\n")
    logger.warning("First administrator created. Credentials saved to %s - you must change the password "
                   "at the first login; the file is deleted afterwards.", target)


def _prepare_database(cfg: Config) -> None:
    conn = db.connect(cfg.db_path)
    try:
        db.init_schema(conn)
        now = now_ts()
        bootstrap(conn, cfg, now=now)
        generated = ensure_admin(conn, password=cfg.admin_password, now=now)
        if generated:
            _save_generated_password(cfg, generated)
        if cfg.mode == "demo" and cfg.seed_history:
            inserted = backfill(conn, now=now, rng=random.Random())
            if inserted:
                logger.info("Generated %s demo queries to fill the history", f"{inserted:,}")
    finally:
        conn.close()


def _rpz_publisher(cfg: Config) -> Callable[[], None]:
    """bind mode: republish the response-policy zone after the log ingestor listed new ML detections.

    Failures propagate: the ingestor logs them and retries later.
    """
    def publish() -> None:
        conn = db.connect(cfg.db_path)
        try:
            BindSync(cfg.bind).publish_rpz(conn, cfg, now=now_ts(), feeds=False)  # the large feeds zone is unchanged
        finally:
            conn.close()

    return publish


def _log_ingestor(cfg: Config) -> BindLogIngestor | None:
    if cfg.mode != "bind" or not cfg.background_jobs:
        return None
    return BindLogIngestor(cfg.db_path, cfg.bind.log_file, on_blocklist_change=_rpz_publisher(cfg))


def _asset_url(path: str) -> str:
    """Static URL with a modification-time version so browsers pick up new CSS/JS."""
    file = STATIC_DIR / path
    version = int(file.stat().st_mtime) if file.exists() else 0
    return url_for("static", filename=path, v=version)


def _wants_json() -> bool:
    return request.path.startswith("/api/")


def _register_error_pages(app: Flask) -> None:
    def respond(code: int, message: str):
        if _wants_json():
            return jsonify({"success": False, "data": None, "error": message}), code
        return render_template("error.html", code=code, message=message), code

    app.register_error_handler(404, lambda _e: respond(404, "Not found"))
    app.register_error_handler(405, lambda _e: respond(405, "Method not allowed"))
    app.register_error_handler(413, lambda _e: respond(413, "Request body too large"))
    app.register_error_handler(500, lambda _e: respond(500, "Internal server error"))


def create_app(config: Config | None = None) -> Flask:
    cfg = config or load_config()
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=cfg.secret_key,
        SESSION_COOKIE_NAME="sentinel_session",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=cfg.secure_cookies,
        PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
        MAX_CONTENT_LENGTH=64 * 1024,
    )
    app.json.sort_keys = False

    _prepare_database(cfg)
    simulator = TrafficSimulator(cfg.db_path) if cfg.mode == "demo" and cfg.simulate else None
    maintenance = MaintenanceWorker(cfg.db_path) if cfg.background_jobs else None
    ingestor = _log_ingestor(cfg)
    app.extensions["sentinel"] = AppState(
        config=cfg, started_at=now_ts(), limiters=security.Limiters.default(),
        simulator=simulator, maintenance=maintenance, ingestor=ingestor,
    )

    security.init_app(app)
    app.teardown_appcontext(close_db)
    app.register_blueprint(auth.bp)
    app.register_blueprint(views.bp)
    api.register(app)
    app.jinja_env.globals.update(
        app_name=APP_NAME, app_version=__version__, asset=_asset_url, demo_mode=cfg.mode == "demo"
    )
    _register_error_pages(app)

    for worker in (simulator, maintenance, ingestor):
        if worker is not None:
            worker.start()
    return app
