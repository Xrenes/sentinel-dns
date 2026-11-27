"""Start the Sentinel DNS web dashboard with the waitress production WSGI server.

    python run.py                                   # demo mode on http://127.0.0.1:8080
    SENTINEL_MODE=bind python run.py                # on the Ubuntu server next to BIND 9 (read-only)
    SENTINEL_SECURE_COOKIES=true SENTINEL_TRUSTED_PROXY=127.0.0.1 python run.py   # behind an HTTPS proxy on this host
"""
from __future__ import annotations

import ipaddress
import logging
import os
from collections.abc import Mapping

from waitress import serve

from dnscore.config import Config, load_config
from web import create_app

logger = logging.getLogger("sentinel")
THREADS = 8
MAX_REQUEST_BODY = 128 * 1024  # waitress refuses larger bodies before buffering them; Flask allows 64 KiB
CHANNEL_TIMEOUT = 30  # seconds an idle client may keep a connection open
PROXY_HEADERS = frozenset({"x-forwarded-for", "x-forwarded-proto"})


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def insecure_bind_problem(config: Config, env: Mapping[str, str]) -> str | None:
    """Plain HTTP on a network address would expose passwords and session cookies on the LAN."""
    if _is_loopback(config.host) or config.secure_cookies or env.get("SENTINEL_ALLOW_INSECURE_HTTP") == "1":
        return None
    return (
        f"Refusing to serve the dashboard on {config.host} over plain HTTP: passwords and session cookies "
        "would cross the network unencrypted. Put it behind HTTPS and set SENTINEL_SECURE_COOKIES=true, "
        "or set SENTINEL_ALLOW_INSECURE_HTTP=1 for an isolated lab demo."
    )


def serve_options(config: Config) -> dict[str, object]:
    """waitress.serve() keyword arguments; proxy headers are honoured only from SENTINEL_TRUSTED_PROXY."""
    options: dict[str, object] = {
        "host": config.host, "port": config.port, "threads": THREADS, "ident": "Sentinel",
        "max_request_body_size": MAX_REQUEST_BODY, "channel_timeout": CHANNEL_TIMEOUT,
    }
    if not config.trusted_proxy:
        return options
    return {
        **options,
        "trusted_proxy": config.trusted_proxy,
        "trusted_proxy_count": 1,  # use the client address the proxy itself appended
        "trusted_proxy_headers": set(PROXY_HEADERS),
        "clear_untrusted_proxy_headers": True,
    }


def main(env: Mapping[str, str] | None = None) -> int:
    environ = os.environ if env is None else env
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)-7s %(name)s: %(message)s")
    if os.name != "nt":
        os.umask(0o077)  # every file we create (database, logs) is private to the service user
    config = load_config(environ)
    problem = insecure_bind_problem(config, environ)
    if problem:
        logger.error(problem)
        return 2
    app = create_app(config)
    logger.info("Dashboard on http://%s:%s (mode: %s)", config.host, config.port, config.mode)
    serve(app, **serve_options(config))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
