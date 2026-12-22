import jwt
from jwt import PyJWK

from app.services.token_service import (
    ALGORITHM,
    ISSUER,
    get_jwks,
)


class TokenValidationError(Exception):
    pass


def verify_access_token(
    token: str,
    expected_audience: str,
) -> dict:

    """Verify an RS256 access token using its matching JWKS key."""

    try:
        header = jwt.get_unverified_header(token)

        if header.get("alg") != ALGORITHM:
            raise TokenValidationError("Invalid token algorithm.")

        if header.get("typ") != "at+jwt":
            raise TokenValidationError("Invalid token type.")

        jwks = get_jwks()["keys"]

        matching_key = next(
            (
                key for key in jwks
                if key["kid"] == header.get("kid")
            ),
            None,
        )

        if matching_key is None:
            raise TokenValidationError("Unknown signing key.")

        public_key = PyJWK.from_dict(matching_key).key

        claims = jwt.decode(
            token,
            public_key,
            algorithms=[ALGORITHM],
            audience=expected_audience,
            issuer=ISSUER,
            options={
                "verify_iat": True,
                "require": [
                    "iss",
                    "sub",
                    "aud",
                    "iat",
                    "exp",
                    "jti",
                ],
            },
        )

        return claims

    except TokenValidationError:
        raise

    except jwt.PyJWTError as exc:
        raise TokenValidationError(
            "Invalid or expired access token."
        ) from exc