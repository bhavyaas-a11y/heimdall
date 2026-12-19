import base64
import hashlib
import secrets
import getpass

import httpx

from app.core.security import verify_password
from app.core.database import SessionLocal
from app.models.client import OAuthClient


BASE_URL = "http://127.0.0.1:8000"
CLIENT_ID = "B6nxrbADgWXZTyRybtG-3JalR25fCnn5"
REDIRECT_URI = "http://localhost:3000/callback"


def generate_pkce():
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def main():
    db = SessionLocal()

    try:
        client = (
            db.query(OAuthClient)
            .filter(OAuthClient.client_id == CLIENT_ID)
            .first()
        )

        if client is None:
            raise RuntimeError("Test OAuth client not found.")

        client_secret = getpass.getpass("Enter test client secret: ")

        if not verify_password(client_secret, client.client_secret_hash):
            raise RuntimeError("Client secret verification failed.")

    finally:
        db.close()

    username = input("Enter test account username: ")
    password = getpass.getpass("Enter test account password: ")

    verifier, challenge = generate_pkce()

    with httpx.Client(follow_redirects=False) as http:
        login = http.post(
            f"{BASE_URL}/auth/login",
            json={"username": username, "password": password},
        )

        print("Login:", login.status_code)
        if login.status_code != 200:
            raise RuntimeError("Login failed.")

        authorize = http.get(
            f"{BASE_URL}/oauth/authorize",
            params={
                "response_type": "code",
                "client_id": CLIENT_ID,
                "redirect_uri": REDIRECT_URI,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": "token-test",
            },
        )

        print("Authorization:", authorize.status_code)
        if authorize.status_code != 302:
            raise RuntimeError("Authorization failed.")

        location = authorize.headers["location"]
        from urllib.parse import urlsplit, parse_qs

        code = parse_qs(urlsplit(location).query)["code"][0]

        token_response = http.post(
            f"{BASE_URL}/oauth/token",
            auth=(CLIENT_ID, client_secret),
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": REDIRECT_URI,
                "code_verifier": verifier,
            },
        )

        print("Token exchange:", token_response.status_code)

        if token_response.status_code != 200:
            print("Error:", token_response.json())
            raise RuntimeError("Token exchange failed.")

        result = token_response.json()

        print("Access token received:", bool(result.get("access_token")))
        print("Token type:", result.get("token_type"))
        print("Expiry:", result.get("expires_in"), "seconds")

        assert result.get("token_type") == "Bearer"
        assert result.get("expires_in") == 900
        assert result.get("access_token")

        print("OAuth authorization-code exchange: PASSED")


if __name__ == "__main__":
    main()
