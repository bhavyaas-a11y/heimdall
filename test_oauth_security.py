import base64
import hashlib
import secrets

from app.services.oauth_service import verify_pkce

# Generate a fresh PKCE verifier and challenge.
verifier = secrets.token_urlsafe(32)

challenge = base64.urlsafe_b64encode(
    hashlib.sha256(verifier.encode("ascii")).digest()
).rstrip(b"=").decode("ascii")

# Test 1: Valid verifier
valid_result = verify_pkce(verifier, challenge, "S256")

# Test 2: Incorrect verifier
invalid_result = verify_pkce(
    secrets.token_urlsafe(32),
    challenge,
    "S256",
)

# Test 3: Unsupported PKCE method
unsupported_result = verify_pkce(
    verifier,
    challenge,
    "plain",
)

print("Valid verifier accepted:", valid_result)
print("Incorrect verifier rejected:", not invalid_result)
print("Unsupported method rejected:", not unsupported_result)

if valid_result and not invalid_result and not unsupported_result:
    print("\nAll PKCE security checks passed!")
else:
    print("\nOne or more PKCE checks failed.")
    raise SystemExit(1)
