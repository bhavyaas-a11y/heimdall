from app.core.database import SessionLocal
from app.models.client import OAuthClient

url = "".join(
    chr(i) for i in [
        104, 116, 116, 112, 58, 47, 47,
        108, 111, 99, 97, 108, 104, 111, 115, 116,
        58, 51, 48, 48, 48, 47,
        99, 97, 108, 108, 98, 97, 99, 107
    ]
)

print("Constructed URL:", ascii(url))
print("URL length:", len(url))

db = SessionLocal()

try:
    clients = db.query(OAuthClient).all()

    for client in clients:
        client.redirect_uris = [url]

    db.commit()
    print("Updated clients:", len(clients))

finally:
    db.close()