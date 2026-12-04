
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
    """Read the cloud API URL from environment or Streamlit secrets."""

    api_url = os.getenv("CANARY_API_URL", "").strip()

    if not api_url:
        try:
            api_url = st.secrets.get("CANARY_API_URL", "")
        except Exception:
            api_url = ""

    return str(api_url).strip().rstrip("/")


# ============================================================
# LOAD EVENTS
# ============================================================

def load_events():

    api_url = get_api_url()

    # CLOUD MODE: Fetch events from Render FastAPI backend
    if api_url:

        try:
            response = requests.get(
                api_url,
                params={"limit": 500},
                timeout=30
            )

            response.raise_for_status()

            data = response.json()

            if not isinstance(data, dict) or "events" not in data:
                raise ValueError(
                    "Unexpected response from CANARY API."
                )

            event_records = data["events"]

            if not isinstance(event_records, list):
                raise ValueError(
                    "Invalid events data received from API."
                )

            return pd.DataFrame(event_records)

        except requests.exceptions.RequestException as error:
            raise RuntimeError(
                f"Unable to connect to CANARY cloud API: {error}"
            ) from error

    # LOCAL MODE: Use SQLite only when no API URL is configured

    if not DATABASE_FILE.exists():
        raise FileNotFoundError(
            f"Local database not found: {DATABASE_FILE}"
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

api_url = get_api_url()

if api_url:
    st.caption("Connection mode: Cloud FastAPI")
else:
    st.caption("Connection mode: Local SQLite")

try:
    events = load_events()

except Exception as error:
    st.error(f"Unable to load security events: {error}")

    if not api_url:
        st.warning(
            "No CANARY_API_URL environment variable was found. "
            "The dashboard is attempting local SQLite mode."
        )

    st.stop()


# Ensure expected columns exist, including when the API returns
# an empty event list.

expected_columns = [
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

for column in expected_columns:
    if column not in events.columns:
        events[column] = None


# ============================================================
# 1. LIVE SECURITY MONITORING
# ============================================================

st.header("1. Live Security Monitoring")

total_events = len(events)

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

st.subheader("Risk Level Distribution")

risk_distribution = pd.DataFrame({
    "Risk Level": ["HIGH", "MEDIUM", "LOW"],
    "Number of Events": [
        high_count,
        medium_count,
        low_count
    ]
})

st.bar_chart(
    risk_distribution,
    x="Risk Level",
    y="Number of Events",
    width="stretch"
)

st.divider()


# ============================================================
# 2. EVENT HISTORY
# ============================================================

st.header("2. Event History")

if events.empty:

    st.info("No security events recorded yet.")

else:

    search = st.text_input(
        "Search by file name or event type"
    )

    filtered_events = events.copy()

    if search:

        filtered_events = filtered_events[
            filtered_events["file_path"]
            .fillna("")
            .astype(str)
            .str.contains(search, case=False, na=False)
            |
            filtered_events["event_type"]
            .fillna("")
            .astype(str)
            .str.contains(search, case=False, na=False)
        ]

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

    st.dataframe(
        filtered_events[history_columns],
        width="stretch",
        hide_index=True
    )

st.divider()


# ============================================================
# 3. MACHINE LEARNING EVALUATION
# ============================================================

st.header("3. Machine Learning Evaluation")

st.write(
    "CANARY combines rule-based detection with two machine "
    "learning models: Isolation Forest and Behavioural Random Forest."
)

st.info(
    "The evaluation results displayed below are based on "
    "synthetic datasets, not real-world ransomware samples."
)


# ============================================================
# MODEL 1: ISOLATION FOREST
# ============================================================

st.subheader("1. Isolation Forest")

st.caption(
    "Unsupervised anomaly detection model that identifies "
    "unusual file activity."
)

col1, col2, col3, col4, col5 = st.columns(5)

col1.metric("Accuracy", "69.0%")
col2.metric("Precision", "81.3%")
col3.metric("Recall", "50.0%")
col4.metric("F1-Score", "0.619")
col5.metric("False Positive Rate", "11.5%")


st.write("Isolation Forest Confusion Matrix")

isolation_matrix = pd.DataFrame(
    [
        [177, 23],
        [100, 100]
    ],
    index=["Actual Normal", "Actual Anomaly"],
    columns=["Predicted Normal", "Predicted Anomaly"]
)

st.dataframe(
    isolation_matrix,
    width="stretch"
)

col1, col2 = st.columns(2)

col1.metric("Batch Prediction Time", "15.859 ms")
col2.metric("Average Time Per Record", "0.0634 ms")

st.divider()


# ============================================================
# MODEL 2: BEHAVIOURAL RANDOM FOREST
# ============================================================

st.subheader("2. Behavioural Random Forest")

st.caption(
    "Supervised classification model that analyses file activity "
    "patterns and classifies behaviour as normal or suspicious."
)

st.write("Features analysed by the model:")

st.markdown(
    """
    - Hour of activity
    - File modifications
    - File creations
    - File deletions
    - File renames
    - Total file activity
    - Number of unique files affected
    - Activity rate
    """
)

st.info(
    "Behavioural Random Forest evaluation metrics will be "
    "displayed here after its evaluation results are verified."
)


# ============================================================
# HYBRID DETECTION APPROACH
# ============================================================

st.subheader("Hybrid Detection Approach")

st.write(
    """
    CANARY combines three detection components:

    1. **Rule-Based Detection:** Uses predefined risk scores
       and activity thresholds.

    2. **Isolation Forest:** Identifies unusual file activity
       using unsupervised anomaly detection.

    3. **Behavioural Random Forest:** Classifies activity using
       learned normal and suspicious behaviour patterns.

    The combined system provides early-warning alerts when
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

