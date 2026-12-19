import base64
import hashlib
import secrets
from datetime import datetime, timedelta, timezone

from app.core.database import SessionLocal
from app.models.authorization_code import AuthorizationCode
from app.models.client import OAuthClient
from app.models.user import User
from app.services.oauth_service import (
    consume_authorization_code,
    create_authorization_code,
)


def make_pkce_pair():
    verifier = secrets.token_urlsafe(32)
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode("ascii")).digest()
    ).rstrip(b"=").decode("ascii")
    return verifier, challenge


db = SessionLocal()

try:
    user = db.query(User).first()
    client = db.query(OAuthClient).filter(
        OAuthClient.is_active.is_(True)
    ).first()

    if user is None or client is None:
        raise RuntimeError("Create a user and OAuth client first.")

    redirect_uri = client.redirect_uris[0]

    # Test 1: Valid code can be consumed.
    verifier, challenge = make_pkce_pair()
    code = create_authorization_code(
        db, client.client_id, user.id, redirect_uri, challenge
    )

    first_result = consume_authorization_code(
        db, code, client.client_id, redirect_uri, verifier
    )

    print("Valid code consumed:", first_result is not None)

    # Test 2: The same code cannot be consumed again.
    second_result = consume_authorization_code(
        db, code, client.client_id, redirect_uri, verifier
    )

    print("Code reuse rejected:", second_result is None)

    # Test 3: Incorrect PKCE verifier is rejected.
    verifier, challenge = make_pkce_pair()
    code = create_authorization_code(
        db, client.client_id, user.id, redirect_uri, challenge
    )

    wrong_verifier = secrets.token_urlsafe(32)

    wrong_pkce_result = consume_authorization_code(
        db, code, client.client_id, redirect_uri, wrong_verifier
    )

    print("Incorrect PKCE rejected:", wrong_pkce_result is None)

    # Test 4: Incorrect redirect URI is rejected.
    verifier, challenge = make_pkce_pair()
    code = create_authorization_code(
        db, client.client_id, user.id, redirect_uri, challenge
    )

    wrong_redirect_result = consume_authorization_code(
        db, code, client.client_id,
        redirect_uri + "/wrong", verifier
    )

    print("Incorrect redirect URI rejected:", wrong_redirect_result is None)
    # Test 5: Expired authorization code is rejected.
    verifier, challenge = make_pkce_pair()

    code = create_authorization_code(
        db, client.client_id, user.id, redirect_uri, challenge
    )

    expired_code_hash = hashlib.sha256(
        code.encode("utf-8")
    ).hexdigest()

    expired_record = (
        db.query(AuthorizationCode)
        .filter(AuthorizationCode.code_hash == expired_code_hash)
        .first()
    )

    expired_record.expires_at = datetime.now(timezone.utc) - timedelta(seconds=10)
    db.commit()

    expired_result = consume_authorization_code(
        db, code, client.client_id, redirect_uri, verifier
    )

    print("Expired code rejected:", expired_result is None)
finally:
    db.close()
