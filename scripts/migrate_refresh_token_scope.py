import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sqlalchemy import inspect, text

from app.core.database import engine


def main() -> None:
    if engine.dialect.name != "sqlite":
        raise RuntimeError("This migration currently supports SQLite only.")

    inspector = inspect(engine)

    if "refresh_tokens" not in inspector.get_table_names():
        raise RuntimeError("refresh_tokens table does not exist.")

    columns = {
        column["name"]
        for column in inspector.get_columns("refresh_tokens")
    }

    if "scope" in columns:
        print("Migration already applied.")
        return

    with engine.begin() as connection:
        connection.execute(
            text(
                "ALTER TABLE refresh_tokens "
                "ADD COLUMN scope VARCHAR(512)"
            )
        )

    print("Migration successful: scope column added.")


if __name__ == "__main__":
    main()
