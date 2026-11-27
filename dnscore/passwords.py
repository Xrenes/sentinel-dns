"""Password hashing (scrypt via Werkzeug). Plain-text passwords are never stored.

scrypt costs ~32 MiB and ~250 ms per call, so concurrent hashing is capped: a flood of
login attempts cannot exhaust the host's memory or CPU.
"""
from __future__ import annotations

import threading
from collections.abc import Callable
from typing import TypeVar

from werkzeug.security import check_password_hash, generate_password_hash

INITIAL_PASSWORD_FILE = "initial_admin_password.txt"
MAX_CONCURRENT_HASHES = 4
SLOT_WAIT_SECONDS = 10

T = TypeVar("T")
_SLOTS = threading.BoundedSemaphore(MAX_CONCURRENT_HASHES)


class HashingBusy(RuntimeError):
    """Too many password hashes are being computed; answer 503 and let the client retry."""


def _bounded(work: Callable[[], T]) -> T:
    if not _SLOTS.acquire(timeout=SLOT_WAIT_SECONDS):
        raise HashingBusy("The server is busy verifying passwords - try again in a moment")
    try:
        return work()
    finally:
        _SLOTS.release()


# Used to spend the same time on unknown usernames as on real ones (prevents user enumeration).
_DUMMY_HASH = generate_password_hash("sentinel-timing-equaliser")


def hash_password(password: str) -> str:
    return _bounded(lambda: generate_password_hash(password))


def verify_password(password_hash: str | None, password: str) -> bool:
    if password_hash is None:
        _bounded(lambda: check_password_hash(_DUMMY_HASH, password))
        return False
    return _bounded(lambda: check_password_hash(password_hash, password))
