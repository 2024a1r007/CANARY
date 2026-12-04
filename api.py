
from database import initialize_database
from pathlib import Path
from datetime import datetime
from typing import Optional
import sqlite3

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field


# ------------------------------------------
# 1. Create the FastAPI application
# ------------------------------------------

app = FastAPI(
    title="CANARY Security API",
    description=(
        "Backend API for CANARY, a behavior-based "
        "file monitoring and early-warning prototype."
    ),
    version="2.0.0",
    telemetry={
        "tracing": False,
        "metrics": False,
        "logs": False
    }
)
# Initialize database when the API application starts
initialize_database()

# ------------------------------------------
# 2. Database configuration
# ------------------------------------------

DATABASE_FILE = Path(__file__).resolve().parent / "canary.db"


def get_connection():
    """Connect to the CANARY SQLite database."""
    connection = sqlite3.connect(DATABASE_FILE)
    connection.row_factory = sqlite3.Row
    return connection


# ------------------------------------------
# 3. Validate incoming event data
# ------------------------------------------

class EventInput(BaseModel):
    event_type: str = Field(min_length=1, max_length=100)
    file_path: str = Field(min_length=1, max_length=1000)

    risk_points: int = Field(ge=0, le=100)
    total_score: int = Field(ge=0, le=100000)
    risk_level: str

    # New ML and hybrid detection fields
    rule_risk_level: Optional[str] = None
    ml_prediction: str = "NOT_RUN"
    ml_anomaly_score: Optional[float] = None
    decoy_triggered: bool = False
    detection_method: str = "RULE_BASED"
    detection_time_ms: Optional[float] = Field(default=None, ge=0)


# ------------------------------------------
# 4. Home endpoint
# ------------------------------------------

@app.get("/")
def home():
    return {
        "project": "CANARY",
        "message": "Security API is running",
        "version": "2.0.0"
    }


# ------------------------------------------
# 5. Health-check endpoint
# ------------------------------------------

@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "database_exists": DATABASE_FILE.exists()
    }


# ------------------------------------------
# 6. Save a new security event
# ------------------------------------------

@app.post("/events", status_code=201)
def create_event(event: EventInput):

    if not DATABASE_FILE.exists():
        raise HTTPException(
            status_code=503,
            detail="CANARY database not found. Run database.py first."
        )

    allowed_levels = {"LOW", "MEDIUM", "HIGH"}

    if event.risk_level not in allowed_levels:
        raise HTTPException(
            status_code=400,
            detail="Risk level must be LOW, MEDIUM, or HIGH."
        )

    rule_level = event.rule_risk_level or event.risk_level

    if rule_level not in allowed_levels:
        raise HTTPException(
            status_code=400,
            detail="Rule risk level must be LOW, MEDIUM, or HIGH."
        )

    allowed_predictions = {"NORMAL", "ANOMALY", "NOT_RUN"}

    if event.ml_prediction not in allowed_predictions:
        raise HTTPException(
            status_code=400,
            detail="ML prediction must be NORMAL, ANOMALY, or NOT_RUN."
        )

    allowed_methods = {
        "RULE_BASED",
        "ML_ANOMALY",
        "DECOY",
        "HYBRID"
    }

    if event.detection_method not in allowed_methods:
        raise HTTPException(
            status_code=400,
            detail="Invalid detection method."
        )

    event_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    try:
        with get_connection() as connection:
            cursor = connection.execute(
                """
                INSERT INTO security_events (
                    event_time,
                    event_type,
                    file_path,
                    risk_points,
                    total_score,
                    risk_level,
                    rule_risk_level,
                    ml_prediction,
                    ml_anomaly_score,
                    decoy_triggered,
                    detection_method,
                    detection_time_ms
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_time,
                    event.event_type,
                    event.file_path,
                    event.risk_points,
                    event.total_score,
                    event.risk_level,
                    rule_level,
                    event.ml_prediction,
                    event.ml_anomaly_score,
                    int(event.decoy_triggered),
                    event.detection_method,
                    event.detection_time_ms
                )
            )

            new_id = cursor.lastrowid

    except sqlite3.Error as error:
        raise HTTPException(
            status_code=500,
            detail="Could not save the security event."
        ) from error

    return {
        "message": "Security event saved successfully",
        "event_id": new_id,
        "event_time": event_time
    }


# ------------------------------------------
# 7. Retrieve security events
# ------------------------------------------

@app.get("/events")
def get_events(limit: int = 50):

    if limit < 1 or limit > 500:
        raise HTTPException(
            status_code=400,
            detail="Limit must be between 1 and 500."
        )

    if not DATABASE_FILE.exists():
        raise HTTPException(
            status_code=503,
            detail="CANARY database not found."
        )

    try:
        with get_connection() as connection:
            rows = connection.execute(
                """
                SELECT
                    id,
                    event_time,
                    event_type,
                    file_path,
                    risk_points,
                    total_score,
                    risk_level,
                    rule_risk_level,
                    ml_prediction,
                    ml_anomaly_score,
                    decoy_triggered,
                    detection_method,
                    detection_time_ms
                FROM security_events
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,)
            ).fetchall()

    except sqlite3.Error as error:
        raise HTTPException(
            status_code=500,
            detail="Could not retrieve security events."
        ) from error

    return {
        "count": len(rows),
        "events": [dict(row) for row in rows]
    }


# ------------------------------------------
# 8. Get risk and detection summary
# ------------------------------------------

@app.get("/summary")
def get_summary():

    if not DATABASE_FILE.exists():
        raise HTTPException(
            status_code=503,
            detail="CANARY database not found."
        )

    try:
        with get_connection() as connection:

            total_events = connection.execute(
                "SELECT COUNT(*) FROM security_events"
            ).fetchone()[0]

            risk_counts = connection.execute(
                """
                SELECT risk_level, COUNT(*) AS total
                FROM security_events
                GROUP BY risk_level
                """
            ).fetchall()

            method_counts = connection.execute(
                """
                SELECT detection_method, COUNT(*) AS total
                FROM security_events
                GROUP BY detection_method
                """
            ).fetchall()

            prediction_counts = connection.execute(
                """
                SELECT ml_prediction, COUNT(*) AS total
                FROM security_events
                GROUP BY ml_prediction
                """
            ).fetchall()

    except sqlite3.Error as error:
        raise HTTPException(
            status_code=500,
            detail="Could not retrieve the security summary."
        ) from error

    risk_summary = {
        "LOW": 0,
        "MEDIUM": 0,
        "HIGH": 0
    }

    for row in risk_counts:
        if row["risk_level"] in risk_summary:
            risk_summary[row["risk_level"]] = row["total"]

    return {
        "total_events": total_events,
        "risk_levels": risk_summary,
        "detection_methods": {
            row["detection_method"]: row["total"]
            for row in method_counts
        },
        "ml_predictions": {
            row["ml_prediction"]: row["total"]
            for row in prediction_counts
        }
    }


    