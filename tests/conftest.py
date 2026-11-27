"""Shared fixtures: every test gets an isolated app backed by a temporary SQLite file."""
from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from pathlib import Path

import pytest
from flask import Flask
from flask.testing import FlaskClient

from dnscore import db
from dnscore.config import Config
from web import create_app

# Neither password may contain its username (password policy).
ADMIN_PASSWORD = "lab-secret-123"
VIEWER_PASSWORD = "watch-only-2026"


class ApiClient:
    """Wraps the Flask test client and sends the session CSRF token on unsafe requests."""

    def __init__(self, client: FlaskClient) -> None:
        self.raw = client

    def _headers(self) -> dict[str, str]:
        with self.raw.session_transaction() as sess:
            return {"X-CSRF-Token": sess.get("_csrf", "")}

    def get(self, url: str):
        return self.raw.get(url)

    def post(self, url: str, json: object | None = None):
        return self.raw.post(url, json=json, headers=self._headers())

    def put(self, url: str, json: object | None = None):
        return self.raw.put(url, json=json, headers=self._headers())

    def patch(self, url: str, json: object | None = None):
        return self.raw.patch(url, json=json, headers=self._headers())

    def delete(self, url: str):
        return self.raw.delete(url, headers=self._headers())


def login(client: FlaskClient, username: str, password: str):
    client.get("/login")
    with client.session_transaction() as sess:
        token = sess.get("_csrf", "")
    return client.post(
        "/login",
        data={"username": username, "password": password, "csrf_token": token},
    )


@pytest.fixture
def config(tmp_path: Path) -> Config:
    return Config(
        mode="demo",
        db_path=tmp_path / "test.db",
        secret_key="test-secret-key",
        simulate=False,
        seed_history=False,
        background_jobs=False,
        admin_password=ADMIN_PASSWORD,
    )


@pytest.fixture
def app(config: Config) -> Flask:
    application = create_app(config)
    application.config.update(TESTING=True)
    return application


@pytest.fixture
def conn(config: Config, app: Flask) -> Iterator[sqlite3.Connection]:
    connection = db.connect(config.db_path)
    yield connection
    connection.close()


@pytest.fixture
def client(app: Flask) -> FlaskClient:
    return app.test_client()


@pytest.fixture
def admin(app: Flask) -> ApiClient:
    client = app.test_client()
    assert login(client, "admin", ADMIN_PASSWORD).status_code == 302
    return ApiClient(client)


@pytest.fixture
def viewer(app: Flask, admin: ApiClient) -> ApiClient:
    created = admin.post(
        "/api/users",
        json={"username": "viewer", "password": VIEWER_PASSWORD, "role": "viewer"},
    )
    assert created.status_code == 201, created.get_json()
    client = app.test_client()
    assert login(client, "viewer", VIEWER_PASSWORD).status_code == 302
    return ApiClient(client)
