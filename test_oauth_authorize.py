import base64
import getpass
import hashlib
import secrets
from urllib.parse import parse_qs, urlsplit

import httpx


BASE_URL = "http://127.0.0.1:8000"

CLIENT_ID = "B6nxrbADgWXZTyRybtG-3JalR25fCnn5"

REDIRECT_URI = "http://localhost:3000/callback"

def main():
    username = input("Username: ")
    password = getpass.getpass("Password: ")

    verifier = secrets.token_urlsafe(32)
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode("ascii")).digest()
    ).rstrip(b"=").decode("ascii")

    state = "heimdall-test-001"

    with httpx.Client(follow_redirects=False) as client:
        login = client.post(
            f"{BASE_URL}/auth/login",
            json={"username": username, "password": password},
        )

        print("\nLogin status:", login.status_code)

        if login.status_code != 200:
            print("Login failed. Authorization test stopped.")
            raise SystemExit(1)

        print(
            "Session cookie stored:",
            "heimdall_session" in client.cookies,
        )

        authorization = client.get(
            f"{BASE_URL}/oauth/authorize",
            params={
                "response_type": "code",
                "client_id": CLIENT_ID,
                "redirect_uri": REDIRECT_URI,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": state,
                "scope": "openid",
                "nonce": "heimdall-oidc-test-nonce",
            },
        )

        print("\nAuthorization status:", authorization.status_code)

        location = authorization.headers.get("location")
        print("Redirect location present:", location is not None)

        if location:
            query = parse_qs(urlsplit(location).query)
            print("Authorization code present:", bool(query.get("code")))
            print("State matches:", query.get("state") == [state])


if __name__ == "__main__":
    main()
