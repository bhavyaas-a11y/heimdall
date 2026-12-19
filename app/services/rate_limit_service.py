import time
from collections import defaultdict, deque
from threading import Lock


MAX_ATTEMPTS = 5
WINDOW_SECONDS = 300
COOLDOWN_SECONDS = 300

_attempts = defaultdict(deque)
_blocked_until = {}
_lock = Lock()


def is_login_blocked(username: str, ip_address: str) -> bool:
    now = time.monotonic()
    keys = [
        f"account:{username.strip().lower()}",
        f"ip:{ip_address}",
    ]

    with _lock:
        for key in keys:
            blocked_until = _blocked_until.get(key, 0)

            if now < blocked_until:
                return True

        return False


def record_failed_login(username: str, ip_address: str) -> None:
    now = time.monotonic()
    keys = [
        f"account:{username.strip().lower()}",
        f"ip:{ip_address}",
    ]

    with _lock:
        for key in keys:
            attempts = _attempts[key]

            while attempts and now - attempts[0] > WINDOW_SECONDS:
                attempts.popleft()

            attempts.append(now)

            if len(attempts) >= MAX_ATTEMPTS:
                _blocked_until[key] = now + COOLDOWN_SECONDS
                attempts.clear()


def clear_login_attempts(username: str) -> None:
    key = f"account:{username.strip().lower()}"

    with _lock:
        _attempts.pop(key, None)
        _blocked_until.pop(key, None)