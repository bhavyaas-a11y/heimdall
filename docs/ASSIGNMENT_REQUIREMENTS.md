# Assignment Requirements and Security Invariants

This document condenses the supplied IMG Winter Assignment 2026 Heimdall brief. The starter pack's `ENDPOINTS.md` is the authoritative source for exact request and response formats.

## Required behaviour

| Area | Required invariant |
|---|---|
| Authorization code | Random, short-lived (60 seconds), single-use; consumption must be atomic. |
| PKCE | Required for every client; S256 only; verify the submitted verifier. |
| Redirect URI | Must exactly match a URI registered for the client. |
| Client registry | Only registered clients may start login; store a hash of each client secret. |
| SSO | A valid gate session can authenticate a second client without another password prompt. |
| Logout | Delete the server-side session and revoke refresh-token families linked to it. |
| JWTs | RS256 only; publish public key(s) as JWKS; reject forged, tampered and expired tokens. |
| Token type | Userinfo/API access must require access-token type `at+jwt`; an ID token is not an access token. |
| Passwords | Store slow password hashes, never plaintext; generic failure for unknown user and wrong password. |
| Refresh tokens | Opaque, hashed at rest, single-use rotation; reuse revokes the entire token family. |
| Rate limiting | Limit by account and source IP; avoid a global lockout affecting unrelated users. |

## Build sequence

1. Configuration, health endpoint and persistence.
2. User and client models, password hashing and client-secret hashing.
3. Authorization request validation and pending-login persistence.
4. Login, SSO session and authorization-code issuance.
5. Atomic code redemption with client authentication, exact redirect and PKCE checks.
6. RS256 access/ID token creation, discovery and JWKS.
7. Userinfo validation and logout.
8. Refresh rotation and family-reuse revocation.
9. Rate limiting, generic errors and attack-script verification.

## Design decisions to document

- Where pending logins, authorization codes, sessions and refresh-token families are stored.
- How one-time consumption is atomic under concurrent requests.
- Password hash algorithm and measured cost.
- Rate-limit keys, thresholds and windows.
- Token and session lifetimes.
- Signing-key storage and rotation.
- Behaviour during database outages.

## Optional extensions

Only after all essentials pass: consent/scopes, TOTP, back-channel logout, observability/audit logs, and multiple replicas behind a load balancer.
