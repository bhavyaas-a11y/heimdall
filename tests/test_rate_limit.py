import app.services.rate_limit_service as limiter


def setup_function():
    limiter._attempts.clear()
    limiter._blocked_until.clear()


def test_five_failed_attempts_block_account_and_ip():
    for _ in range(5):
        limiter.record_failed_login("alice", "127.0.0.1")

    assert limiter.is_login_blocked("alice", "127.0.0.1")


def test_account_block_does_not_block_different_account():
    for i in range(5):
        limiter.record_failed_login(
            "alice",
            f"127.0.0.{i + 1}",
        )

    assert limiter.is_login_blocked("alice", "127.0.0.10")

    assert not limiter.is_login_blocked("bob", "127.0.0.10")


def test_successful_login_clears_account_attempts_only():
    for _ in range(4):
        limiter.record_failed_login("alice", "127.0.0.1")

    limiter.clear_login_attempts("alice")

    assert not limiter.is_login_blocked("alice", "127.0.0.1")

    assert len(limiter._attempts["ip:127.0.0.1"]) == 4


def test_different_ip_has_separate_attempt_history():
    for _ in range(4):
        limiter.record_failed_login("alice", "127.0.0.1")

    assert not limiter.is_login_blocked("alice", "127.0.0.2")
