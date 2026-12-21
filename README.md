# Heimdall

A local-first OAuth 2.0 and OpenID Connect (OIDC) identity provider built using Python and FastAPI.

## Features

- OAuth 2.0 Authorization Code Flow
- Mandatory PKCE with S256
- OpenID Connect ID tokens
- RS256 JWT signing
- Public JWKS endpoint
- User registration and authentication
- Argon2id password hashing
- Server-side session management
- Authorization code expiration and single-use validation
- Refresh token rotation and replay detection
- Login rate limiting
- Redirect URI validation

## Technology Stack

- Python 3.13
- FastAPI
- SQLAlchemy
- SQLite
- PyJWT
- Cryptography
- pwdlib / Argon2id
- Pytest

## Run Locally

Activate your virtual environment:

    source .venv/bin/activate

Install dependencies:

    python -m pip install -r requirements.txt

Start the application:

    python -m uvicorn app.main:app --reload

API documentation: http://127.0.0.1:8000/docs

## Run Tests

    python -m pytest -v

## Security

- Passwords are hashed using Argon2id.
- Authorization codes require PKCE.
- Authorization codes are short-lived and single-use.
- Refresh tokens use rotation and replay detection.
- Login attempts are rate-limited.
- Private signing keys must never be committed.

## Current Status

Core OAuth 2.0 and OIDC functionality is implemented.

Security hardening, additional testing, and documentation are ongoing.

## Limitations

Heimdall is a development-stage project, not a production-ready identity provider.

Further work includes key rotation, distributed rate limiting, PostgreSQL support, concurrency testing, and production deployment security.

## License

To be decided.
## Signing Key Setup

Heimdall uses an RSA private key to sign JWTs and a corresponding public key to verify them.

Expected files inside `keys/`:

- `private.pem` — private signing key; never commit or share it.
- `public.pem` — public verification key.

To generate a new key pair:

```bash
mkdir -p keys
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out keys/private.pem
openssl pkey -in keys/private.pem -pubout -out keys/public.pem
chmod 600 keys/private.pem
chmod 644 keys/public.pem
