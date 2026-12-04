
import sqlite3
from pathlib import Path

# ============================================================
# DATABASE CONFIGURATION
# ============================================================

DATABASE_FILE = Path(__file__).resolve().parent / "canary.db"


# ============================================================
# DATABASE INITIALIZATION
# ============================================================

def initialize_database():
    """Create the CANARY database and preserve existing events."""

    connection = sqlite3.connect(DATABASE_FILE)

    try:
        cursor = connection.cursor()

        # Create the table if it does not already exist.
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS security_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_time TEXT NOT NULL,
                event_type TEXT NOT NULL,
                file_path TEXT NOT NULL,
                risk_points INTEGER NOT NULL,
                total_score INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                rule_risk_level TEXT,
                ml_prediction TEXT DEFAULT 'NOT_RUN',
                ml_anomaly_score REAL,
                decoy_triggered INTEGER NOT NULL DEFAULT 0,
                detection_method TEXT DEFAULT 'RULE_BASED',
                detection_time_ms REAL
            )
        """)

        # Check existing columns for database migration.
        cursor.execute("PRAGMA table_info(security_events)")
        existing_columns = {
            column[1] for column in cursor.fetchall()
        }

        # Add missing columns without deleting existing records.
        migrations = {
            "rule_risk_level": "TEXT",
            "ml_prediction": "TEXT DEFAULT 'NOT_RUN'",
            "ml_anomaly_score": "REAL",
            "decoy_triggered": "INTEGER NOT NULL DEFAULT 0",
            "detection_method": "TEXT DEFAULT 'RULE_BASED'",
            "detection_time_ms": "REAL"
        }

        for column_name, column_type in migrations.items():
            if column_name not in existing_columns:
                cursor.execute(
                    f"ALTER TABLE security_events "
                    f"ADD COLUMN {column_name} {column_type}"
                )

        connection.commit()

        # Verify the number of existing events.
        cursor.execute(
            "SELECT COUNT(*) FROM security_events"
        )
        total_events = cursor.fetchone()[0]

        print("CANARY database initialized successfully.")
        print(f"Existing events preserved: {total_events}")

    except sqlite3.Error:
        connection.rollback()
        raise

    finally:
        connection.close()

