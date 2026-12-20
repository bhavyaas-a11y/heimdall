import getpass

import httpx

username = input("Username: ")
password = getpass.getpass("Password: ")

response = httpx.post(
    "http://127.0.0.1:8000/auth/login",
    json={
        "username": username,
        "password": password,
    },
)

print("Status:", response.status_code)
print("Login response:", response.json())
print("Set-Cookie present:", "set-cookie" in response.headers)
print("Cookie stored:", "heimdall_session" in response.cookies)
