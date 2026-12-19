from datetime import datetime, timedelta, timezone

from app.core.database import SessionLocal
from app.models.refresh_token import RefreshToken
from app.services.refresh_token_service import (
    create_refresh_token,
    rotate_refresh_token,
    hash_refresh_token,
)


db = SessionLocal()

try:
    # 1. Create initial refresh token
    original_token, family_id = create_refresh_token(
        db=db,
        user_id=1,
        client_id="refresh-test-client",
    )

    original = db.query(RefreshToken).filter(
        RefreshToken.token_hash == hash_refresh_token(original_token)
    ).first()

    assert original is not None
    assert original.is_used is False
    print("Token creation: PASSED")

    # 2. Rotate the token
    result = rotate_refresh_token(
        db=db,
        raw_token=original_token,
        client_id="refresh-test-client",
    )

    assert result is not None
    replacement_token, user_id = result

    assert user_id == 1

    original = db.query(RefreshToken).filter(
        RefreshToken.token_hash == hash_refresh_token(original_token)
    ).first()

    assert original.is_used is True
    print("Single-use rotation: PASSED")

    # 3. Reuse the original token
    reused = rotate_refresh_token(
        db=db,
        raw_token=original_token,
        client_id="refresh-test-client",
    )

    assert reused is None

    family_records = db.query(RefreshToken).filter(
        RefreshToken.family_id == family_id
    ).all()

    assert all(record.revoked_at is not None for record in family_records)
    print("Reuse detection and family revocation: PASSED")

    # 4. Verify replacement cannot be used after family revocation
    rejected = rotate_refresh_token(
        db=db,
        raw_token=replacement_token,
        client_id="refresh-test-client",
    )

    assert rejected is None
    print("Revoked family protection: PASSED")

finally:
    db.query(RefreshToken).filter(
        RefreshToken.client_id == "refresh-test-client"
    ).delete(synchronize_session=False)
    db.commit()
    db.close()
