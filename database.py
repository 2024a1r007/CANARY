
import sqlite3
from pathlib import Path

DATABASE_FILE = Path(__file__).resolve().parent / "canary.db"


def initialize_database():
    connection = sqlite3.connect(DATABASE_FILE)

    try:
        cursor = connection.cursor()

        # Create the original table if it does not exist.
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS security_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_time TEXT NOT NULL,
                event_type TEXT NOT NULL,
                file_path TEXT NOT NULL,
                risk_points INTEGER NOT NULL,
                total_score INTEGER NOT NULL,
                risk_level TEXT NOT NULL
            )
        """)

        # Check which columns already exist.
        cursor.execute("PRAGMA table_info(security_events)")
        existing_columns = {
            column[1] for column in cursor.fetchall()
        }

        # Add ML and hybrid detection fields safely.
        new_columns = {
            "rule_risk_level": "TEXT",
            "ml_prediction": "TEXT DEFAULT 'NOT_RUN'",
            "ml_anomaly_score": "REAL",
            "decoy_triggered": "INTEGER NOT NULL DEFAULT 0",
            "detection_method": "TEXT DEFAULT 'RULE_BASED'",
            "detection_time_ms": "REAL"
        }

        for column_name, column_type in new_columns.items():
            if column_name not in existing_columns:
                cursor.execute(
                    f"ALTER TABLE security_events "
                    f"ADD COLUMN {column_name} {column_type}"
                )
                print(f"Added column: {column_name}")

        connection.commit()

        print("\nCANARY database initialized successfully.")
        print(f"Database location: {DATABASE_FILE}")

        cursor.execute("SELECT COUNT(*) FROM security_events")
        print(f"Existing events preserved: {cursor.fetchone()[0]}")

    finally:
        connection.close()


if __name__ == "__main__":
    initialize_database()

