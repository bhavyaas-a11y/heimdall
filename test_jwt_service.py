from app.services.jwt_service import (
    TokenValidationError,
    verify_access_token,
)
from app.services.token_service import (
    create_access_token,
)

CLIENT_ID = "heimdall-test-client"

token = create_access_token(
    user_id=1,
    client_id=CLIENT_ID,
)

# Valid token
claims = verify_access_token(token, CLIENT_ID)

assert claims["sub"] == "1"
assert claims["aud"] == CLIENT_ID

print("Valid token verification: PASSED")

# Wrong audience
try:
    verify_access_token(token, "wrong-client")
    raise AssertionError("Wrong audience was accepted.")
except TokenValidationError:
    print("Audience validation: PASSED")

# Tampered token
parts = token.split(".")
tampered_token = parts[0] + "." + parts[1] + "x." + parts[2]

try:
    verify_access_token(tampered_token, CLIENT_ID)
    raise AssertionError("Tampered token was accepted.")
except TokenValidationError:
    print("Signature validation: PASSED")

# Wrong token type
import jwt

wrong_type_token = jwt.encode(
    claims,
    __import__("app.services.token_service", fromlist=["load_private_key"]).load_private_key(),
    algorithm="RS256",
    headers={
        "typ": "JWT",
        "kid": __import__("app.services.token_service", fromlist=["get_jwks"]).get_jwks()["keys"][0]["kid"],
    },
)

try:
    verify_access_token(wrong_type_token, CLIENT_ID)
    raise AssertionError("Wrong token type was accepted.")
except TokenValidationError:
    print("Token type validation: PASSED")
