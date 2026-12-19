supported_scopes = {"openid"}

tests = {
    "openid": True,
    "": True,
    "email": False,
    "profile": False,
    "openid email": False,
    "admin": False,
}

for scope, expected in tests.items():
    actual = set(scope.split()).issubset(supported_scopes)

    result = "PASS" if actual == expected else "FAIL"

    print(f"{scope!r}: {result}")
