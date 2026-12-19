import jwt

from app.services.token_service import (
    create_access_token,
    load_public_key,
    ALGORITHM,
    ISSUER,
)

token = create_access_token(
    user_id=1,
    client_id="test-client",
)

decoded = jwt.decode(
    token,
    load_public_key(),
    algorithms=[ALGORITHM],
    audience="test-client",
    issuer=ISSUER,
)

assert decoded["sub"] == "1"
assert decoded["aud"] == "test-client"
assert decoded["iss"] == ISSUER
assert decoded["exp"] > decoded["iat"]

header = jwt.get_unverified_header(token)
assert header["alg"] == "RS256"
assert header["typ"] == "at+jwt"

print("RS256 signing: PASSED")
print("Signature verification: PASSED")
print("Token claims: PASSED")
print("Token type validation: PASSED")
