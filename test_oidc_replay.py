import base64
import getpass
import hashlib
import secrets
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt

from app.services.token_service import (
    load_public_key,
    ISSUER,
    ALGORITHM,
)

BASE_URL = "http://127.0.0.1:8000"
CLIENT_ID = "B6nxrbADgWXZTyRybtG-3JalR25fCnn5"
REDIRECT_URI = "http://localhost:3000/callback"


def main():
    username = input("Username: ")
    password = getpass.getpass("Password: ")
    client_secret = getpass.getpass("OAuth client secret: ")

    verifier = secrets.token_urlsafe(32)
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode("ascii")).digest()
    ).rstrip(b"=").decode("ascii")

    state = secrets.token_urlsafe(16)
    nonce = secrets.token_urlsafe(16)

    with httpx.Client(follow_redirects=False) as client:
        login = client.post(
            f"{BASE_URL}/auth/login",
            json={"username": username, "password": password},
        )
        print("Login status:", login.status_code)

        if login.status_code != 200:
            print("Login failed.")
            return

        authorization = client.get(
            f"{BASE_URL}/oauth/authorize",
            params={
                "response_type": "code",
                "client_id": CLIENT_ID,
                "redirect_uri": REDIRECT_URI,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "scope": "openid",
                "nonce": nonce,
                "state": state,
            },
        )

        print("Authorization status:", authorization.status_code)

        if authorization.status_code != 302:
            print("Authorization failed.")
            return

        query = parse_qs(urlsplit(
            authorization.headers["location"]
        ).query)

        if query.get("state") != [state] or not query.get("code"):
            print("Authorization redirect validation failed.")
            return

        code = query["code"][0]

        token_response = client.post(
            f"{BASE_URL}/oauth/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": REDIRECT_URI,
                "code_verifier": verifier,
            },
            auth=(CLIENT_ID, client_secret),
        )

        print("Token exchange status:", token_response.status_code)

        if token_response.status_code != 200:
            print("Token exchange failed.")
            print("Response:", token_response.status_code)
            return

        tokens = token_response.json()

        print("Access token present:", bool(tokens.get("access_token")))
        print("Refresh token present:", bool(tokens.get("refresh_token")))
        print("ID token present:", bool(tokens.get("id_token")))

        id_token = tokens.get("id_token")

        if not id_token:
            print("ID token missing.")
            return

        claims = jwt.decode(
            id_token,
            load_public_key(),
            algorithms=[ALGORITHM],
            audience=CLIENT_ID,
            issuer=ISSUER,
        )

        print("Issuer valid:", claims["iss"] == ISSUER)
        print("Audience valid:", claims["aud"] == CLIENT_ID)
        print("Nonce valid:", claims.get("nonce") == nonce)
        print("Subject present:", bool(claims.get("sub")))

        header = jwt.get_unverified_header(id_token)
        print("ID token type valid:", header.get("typ") == "JWT")
        replay_response = client.post(
            f"{BASE_URL}/oauth/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": REDIRECT_URI,
                "code_verifier": verifier,
            },
            auth=(CLIENT_ID, client_secret),
        )

        print("Replay status:", replay_response.status_code)
        print(
            "Replay rejected:",
            replay_response.status_code == 400,
        )

if __name__ == "__main__":
    main()
