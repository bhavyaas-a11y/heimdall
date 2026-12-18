# Heimdall — Aegis Gate

> Build the gate every app trusts.

**IMG Winter Assignment 2026 · Individual project**

Aegis Gate is a self-built identity provider for multiple client applications. It implements the required OAuth 2.0 Authorization Code flow with PKCE and the OpenID Connect identity layer, so client applications can authenticate users without handling their passwords.

> **Project status:** Initial repository scaffold. Authentication endpoints and security controls are not implemented yet. Do not use this project to protect real accounts or production services.

## Assignment requirements

The implementation must satisfy all eight essential requirements from the assignment:

1. Authorization-code login handshake; codes expire after 60 seconds and can be redeemed once.
2. Mandatory PKCE using S256 and exact registered redirect-URI matching.
3. Client registry; store only hashes of client secrets.
4. Single sign-on (SSO); logout invalidates the server-side session and associated refresh-token families.
5. RS256-signed access and ID tokens, public JWKS endpoint, strict token-type validation.
6. Slow password hashing, generic login failures and username-enumeration resistance.
7. Single-use refresh-token rotation; detect reuse and revoke the token family.
8. Account- and IP-based rate limiting without globally locking out other users.

Optional extensions, to be attempted only after the essentials work: consent, TOTP, back-channel logout, audit/metrics, and multi-instance resilience.

## Planned technology

- **Language:** Python 3.12+
- **Web framework:** FastAPI
- **Database:** SQLite for the first local milestone; PostgreSQL can be introduced for concurrency/resilience work.
- **Persistence:** SQLAlchemy
- **Password hashing:** bcrypt (via a maintained password-hashing library)
- **Token signing:** RS256 using a standard cryptographic library; no custom cryptography.
- **Tests:** pytest and the assignment-provided handshake/attack scripts.

The framework and standard libraries are implementation choices; the assignment's endpoint specification remains the source of truth.

## Repository layout

```text
heimdall/
├── app/
│   ├── main.py                 # FastAPI application and health endpoint
│   ├── config.py               # Environment-based configuration
│   ├── api/                    # HTTP route handlers
│   ├── core/                   # Passwords, PKCE, tokens, rate limiting
│   ├── models/                 # Persistent entities
│   └── services/               # Login, code, session and refresh services
├── tests/                      # Unit and integration tests
├── scripts/                    # Local setup / admin commands
├── docs/                       # Design notes and implementation decisions
├── .env.example
├── .gitignore
├── requirements.txt
└── README.md
```

## Getting started

Prerequisites: Python 3.12+ and Git.

```bash
git clone https://github.com/bhavyaas-a11y/heimdall.git
cd heimdall

python -m venv .venv
source .venv/bin/activate       # Windows: .venv\Scripts\activate

python -m pip install -r requirements.txt
cp .env.example .env
uvicorn app.main:app --reload --host 127.0.0.1 --port 8080
```

The initial scaffold exposes `GET /health`. The remaining endpoints will be implemented against [the assignment endpoint contract](docs/ASSIGNMENT_REQUIREMENTS.md).

## Development milestones

- [ ] **M0 — Foundation:** application starts, configuration, health check, database connection and test setup.
- [ ] **M1 — Identity data:** user records, password hashing, client registration and safe secret storage.
- [ ] **M2 — Login handshake:** authorization request, login page, one-time authorization code and PKCE exchange.
- [ ] **M3 — Tokens:** RS256 signing, discovery/JWKS, ID/access token validation and userinfo.
- [ ] **M4 — SSO and lifecycle:** session persistence, logout, refresh rotation and token-family reuse detection.
- [ ] **M5 — Defences:** exact redirects, rate limiting, generic authentication errors and attack tests.
- [ ] **M6 — Verification:** run the supplied handshake and attack scripts; document actual results.
- [ ] **M7 — Optional resilience:** shared persistence/key material, multiple instances and load/storm testing.

## Security rules

- Never commit `.env`, private signing keys, real client secrets, user databases or test-user CSVs.
- Never implement custom cryptographic algorithms.
- Do not use a ready-made OAuth/OIDC identity-provider server or hosted identity service; this assignment requires building the gate.
- Keep authorization codes, sessions and refresh-token state in persistent storage, not process-local dictionaries.
- Treat the official endpoint specification and attack scripts as the compatibility contract.

## Assignment material

The starter pack is intended to be preserved in this repository under `starter-pack/`. Its key documents are:

- Login flow walkthrough
- Attack breakdown
- Sample client application
- Exact endpoint specifications
- Handshake, attack, load and storm test scripts
- README submission template

## Current limitations

This is an early scaffold, not a finished identity provider. In particular, no login, authorization, token exchange, refresh, userinfo or logout flow should be considered implemented until the corresponding code and tests are added. README test results will be updated only after the tests have actually been run.

## References

- IMG Winter Assignment 2026 — Heimdall problem statement (provided with the project).
- OAuth 2.0 Authorization Framework, RFC 6749.
- Proof Key for Code Exchange (PKCE), RFC 7636.
- OpenID Connect Core 1.0.
- JSON Web Token (JWT), RFC 7519.
- JSON Web Key (JWK), RFC 7517.
