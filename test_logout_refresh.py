import base64
import hashlib
import secrets
import getpass
from urllib.parse import urlsplit, parse_qs

import httpx

from app.core.database import SessionLocal
from app.core.security import verify_password
from app.models.client import OAuthClient


BASE_URL = "http://127.0.0.1:8000"
CLIENT_ID = "B6nxrbADgWXZTyRybtG-3JalR25fCnn5"
REDIRECT_URI = "http://localhost:3000/callback"


def generate_pkce():
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(
        digest
    ).rstrip(b"=").decode("ascii")
    return verifier, challenge


def main():
    db = SessionLocal()

    try:
        client = db.query(OAuthClient).filter(
            OAuthClient.client_id == CLIENT_ID
        ).first()

        if client is None:
            raise RuntimeError("Test OAuth client not found.")

        client_secret = getpass.getpass("Test client secret: ")

        if not verify_password(client_secret, client.client_secret_hash):
            raise RuntimeError("Client secret verification failed.")
    finally:
        db.close()

    username = input("Test account username: ")
    password = getpass.getpass("Test account password: ")

    verifier, challenge = generate_pkce()

    with httpx.Client(follow_redirects=False) as http:
        login = http.post(
            f"{BASE_URL}/auth/login",
            json={"username": username, "password": password},
        )
        print("Login:", login.status_code)
        assert login.status_code == 200

        authorize = http.get(
            f"{BASE_URL}/oauth/authorize",
            params={
                "response_type": "code",
                "client_id": CLIENT_ID,
                "redirect_uri": REDIRECT_URI,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": "logout-test",
            },
        )
        print("Authorization:", authorize.status_code)
        assert authorize.status_code == 302

        code = parse_qs(
            urlsplit(authorize.headers["location"]).query
        )["code"][0]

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
        assert token_response.status_code == 200

        refresh = token_response.json()["refresh_token"]
        print("Refresh token issued: PASSED")

        logout = http.post(f"{BASE_URL}/auth/logout")
        print("Logout:", logout.status_code)
        assert logout.status_code == 200
        assert "heimdall_session" not in http.cookies
        print("Session logout: PASSED")

        rejected = http.post(
            f"{BASE_URL}/oauth/token",
            auth=(CLIENT_ID, client_secret),
            data={
                "grant_type": "refresh_token",
                "refresh_token": refresh,
            },
        )
        print("Refresh after logout:", rejected.status_code)
        assert rejected.status_code == 400
        print("Refresh-token rejection after logout: PASSED")


if __name__ == "__main__":
    main()
