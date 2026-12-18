# Architecture Decision Log

Record decisions here as they are made and implemented. Do not describe planned behaviour as completed behaviour.

## Initial choices

- **Language:** Python. The supplied sample client and test harness are Python-based.
- **Web framework:** FastAPI, selected for a small, typed HTTP API and straightforward local development.
- **Initial persistence target:** SQLite for the first local milestone. Revisit PostgreSQL before relying on concurrent one-time token consumption or attempting the multi-instance bonus.
- **Cryptography:** use established libraries for password hashing, random generation and RS256 signing; do not write cryptographic primitives.
- **Scope:** implement the assignment's required subset, not a general-purpose OAuth/OIDC server.

## To decide with implementation evidence

- Database transaction strategy for atomic authorization-code and refresh-token consumption.
- Password-hashing algorithm and measured parameters on the development machine.
- Rate-limit thresholds and windows for account and IP dimensions.
- SSO and refresh-token lifetimes.
- Signing-key rotation and key identifier strategy.
