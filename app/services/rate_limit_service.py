import time
from collections import defaultdict, deque
from threading import Lock

MAX_ATTEMPTS = 5
WINDOW_SECONDS = 300
COOLDOWN_SECONDS = 300

_attempts = defaultdict(deque)
_blocked_until = {}
_lock = Lock()


def _cleanup_expired_entries(now: float) -> None:
    """Remove expired cooldowns and stale attempt histories."""
    expired_blocks = [
        key
        for key, blocked_until in _blocked_until.items()
        if now >= blocked_until
    ]

    for key in expired_blocks:
        _blocked_until.pop(key, None)

    stale_keys = []

    for key, attempts in _attempts.items():
        while attempts and now - attempts[0] > WINDOW_SECONDS:
            attempts.popleft()

        if not attempts:
            stale_keys.append(key)

    for key in stale_keys:
        _attempts.pop(key, None)


def is_login_blocked(username: str, ip_address: str) -> bool:
    now = time.monotonic()

    keys = [
        f"account:{username.strip().lower()}",
        f"ip:{ip_address}",
    ]

    with _lock:
        _cleanup_expired_entries(now)

        return any(
            now < _blocked_until.get(key, 0)
            for key in keys
        )


def record_failed_login(username: str, ip_address: str) -> None:
    now = time.monotonic()

    keys = [
        f"account:{username.strip().lower()}",
        f"ip:{ip_address}",
    ]

    with _lock:
        _cleanup_expired_entries(now)

        for key in keys:
            attempts = _attempts[key]
            attempts.append(now)

            if len(attempts) >= MAX_ATTEMPTS:
                _blocked_until[key] = now + COOLDOWN_SECONDS
                attempts.clear()


def clear_login_attempts(username: str) -> None:
    key = f"account:{username.strip().lower()}"

    with _lock:
        _attempts.pop(key, None)
        _blocked_until.pop(key, None)