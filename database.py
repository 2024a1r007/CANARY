
import os
import sqlite3
from pathlib import Path

import pandas as pd
import requests
import streamlit as st


# ============================================================
# PAGE CONFIGURATION
# ============================================================

st.set_page_config(
    page_title="CANARY Security Dashboard",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ CANARY Security Dashboard")

st.caption(
    "Behaviour-based file monitoring and ransomware early-warning prototype."
)


# ============================================================
# CONFIGURATION
# ============================================================

DATABASE_FILE = Path(__file__).resolve().parent / "canary.db"


def get_api_url():
    """Get the cloud API URL from environment variables or Streamlit secrets."""

    api_url = os.getenv("CANARY_API_URL", "").strip()

    if not api_url:
        try:
            api_url = st.secrets.get("CANARY_API_URL", "").strip()
        except Exception:
            api_url = ""

    return api_url.rstrip("/")


# ============================================================
# LOAD EVENTS
# ============================================================

def load_events():

    api_url = get_api_url()

    # CLOUD MODE: Fetch events from hosted FastAPI backend
    if api_url:

        response = requests.get(
            api_url,
            timeout=15
        )

        response.raise_for_status()

        data = response.json()

        event_records = data.get("events", [])

        return pd.DataFrame(event_records)

    # LOCAL MODE: Read from SQLite database
    if not DATABASE_FILE.exists():
        raise FileNotFoundError(
            f"Database not found: {DATABASE_FILE}"
        )

    connection = sqlite3.connect(DATABASE_FILE)

    try:
        events = pd.read_sql_query(
            """
            SELECT *
            FROM security_events
            ORDER BY id DESC
            """,
            connection
        )

    finally:
        connection.close()

    return events


# ============================================================
# REFRESH DASHBOARD
# ============================================================

if st.button("🔄 Refresh Dashboard"):
    st.rerun()


# ============================================================
# LOAD DATA
# ============================================================

try:
    events = load_events()

except requests.exceptions.RequestException as error:
    st.error(f"Unable to connect to CANARY API: {error}")
    st.stop()

except Exception as error:
    st.error(f"Unable to load security events: {error}")
    st.stop()


# ============================================================
# 1. LIVE SECURITY MONITORING
# ============================================================

st.header("1. Live Security Monitoring")

total_events = len(events)

if events.empty:
    high_count = 0
    medium_count = 0
    low_count = 0

else:
    risk_levels = (
        events["risk_level"]
        .fillna("")
        .astype(str)
        .str.upper()
    )

    high_count = int((risk_levels == "HIGH").sum())
    medium_count = int((risk_levels == "MEDIUM").sum())
    low_count = int((risk_levels == "LOW").sum())


# SECURITY METRICS

col1, col2, col3, col4 = st.columns(4)

col1.metric("Total Events", total_events)
col2.metric("High Risk", high_count)
col3.metric("Medium Risk", medium_count)
col4.metric("Low Risk", low_count)


# RISK DISTRIBUTION

st.subheader("Risk Distribution")

if total_events > 0:

    risk_data = pd.DataFrame({
        "Risk Level": ["HIGH", "MEDIUM", "LOW"],
        "Number of Events": [
            high_count,
            medium_count,
            low_count
        ]
    })

    st.bar_chart(
        risk_data.set_index("Risk Level")
    )

else:
    st.info("No security events recorded yet.")


# ============================================================
# 2. EVENT HISTORY
# ============================================================

st.header("2. Event History")

if events.empty:

    st.info("No event history available.")

else:

    # Select available columns safely
    history_columns = [
        "id",
        "event_time",
        "event_type",
        "file_path",
        "risk_points",
        "total_score",
        "risk_level",
        "rule_risk_level",
        "ml_prediction",
        "ml_anomaly_score",
        "decoy_triggered",
        "detection_method",
        "detection_time_ms"
    ]

    available_columns = [
        column
        for column in history_columns
        if column in events.columns
    ]

    history = events[available_columns].copy()

    st.dataframe(
        history,
        use_container_width=True,
        hide_index=True
    )


# ============================================================
# 3. MACHINE LEARNING EVALUATION
# ============================================================

st.header("3. Machine Learning Evaluation")

st.caption(
    "CANARY combines rule-based detection with two machine learning "
    "models to identify suspicious file activity."
)


# ============================================================
# MODEL 1: ISOLATION FOREST
# ============================================================

st.subheader("Model 1: Isolation Forest")

st.write(
    """
    **Type:** Unsupervised anomaly detection

    Isolation Forest identifies unusual file activity by learning
    patterns in normal behaviour and detecting observations that
    differ significantly from those patterns.

    **Input features:**
    - Number of modifications
    - Number of renames
    - Number of deletions
    - File activity rate
    """
)

st.markdown("**Evaluation Results (Synthetic Dataset)**")

col1, col2, col3, col4 = st.columns(4)

col1.metric("Accuracy", "69.0%")
col2.metric("Precision", "81.3%")
col3.metric("Recall", "50.0%")
col4.metric("F1 Score", "0.619")

st.write("**False Positive Rate:** 11.5%")

st.write("**Confusion Matrix:**")

confusion_matrix = pd.DataFrame(
    [
        [177, 23],
        [100, 100]
    ],
    index=["Actual Normal", "Actual Suspicious"],
    columns=["Predicted Normal", "Predicted Suspicious"]
)

st.dataframe(
    confusion_matrix,
    use_container_width=True
)

st.caption(
    "Evaluation batch time: 15.859 ms | "
    "Average processing time: 0.0634 ms"
)


# ============================================================
# MODEL 2: BEHAVIOURAL RANDOM FOREST
# ============================================================

st.subheader("Model 2: Behavioural Random Forest")

st.write(
    """
    **Type:** Supervised machine learning classification

    The Behavioural Random Forest model learns patterns from
    labelled normal and suspicious file activity.

    It uses activity patterns to help identify behaviour that
    differs from the user's usual file activity.
    
    **Input features:**
    - Hour sine and cosine
    - Number of modifications
    - Number of creations
    - Number of deletions
    - Number of renames
    - Total activity
    - Number of unique files
    - Activity rate
    """
)

st.info(
    "The Behavioural Random Forest evaluation metrics will be "
    "displayed here after the model's evaluation results have "
    "been verified. No unverified performance figures are shown."
)


# ============================================================
# HYBRID DETECTION APPROACH
# ============================================================

st.subheader("Hybrid Detection Approach")

st.write(
    """
    CANARY combines three detection components:

    1. **Rule-Based Detection:** Uses predefined risk scores and
       activity thresholds to identify suspicious file operations.

    2. **Isolation Forest:** Identifies unusual file activity
       using unsupervised anomaly detection.

    3. **Behavioural Random Forest:** Classifies activity using
       learned normal and suspicious behaviour patterns.

    The combined system provides an early-warning alert when
    suspicious activity is detected.
    """
)


# ============================================================
# EVALUATION NOTE
# ============================================================

st.divider()

st.caption(
    """
    Evaluation note: Machine learning evaluation results shown
    above are based on synthetic datasets. They do not represent
    guaranteed real-world ransomware detection accuracy.

    CANARY is an academic early-warning prototype. Detection
    alerts do not guarantee that files will be protected from
    modification or loss.
    """
)

