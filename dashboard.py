
import os
import sqlite3
from pathlib import Path

import pandas as pd
import requests
import streamlit as st


# ============================================================
# 1. PAGE CONFIGURATION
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
# 2. CONNECTION CONFIGURATION
# ============================================================

DATABASE_FILE = Path(__file__).resolve().parent / "canary.db"

# Cloud API URL is configured in Render environment variables.
API_URL = os.getenv("CANARY_API_URL", "").strip()


# ============================================================
# 3. LOAD SECURITY EVENTS
# ============================================================

def load_events():

    # CLOUD MODE: Fetch events from Render API
    if API_URL:

        response = requests.get(
            API_URL,
            params={"limit": 500},
            timeout=30
        )

        response.raise_for_status()

        result = response.json()

        event_list = result.get("events", [])

        return pd.DataFrame(event_list)

    # LOCAL MODE: Read events from SQLite
    if not DATABASE_FILE.exists():
        return pd.DataFrame()

    connection = sqlite3.connect(DATABASE_FILE)

    try:

        query = """
            SELECT *
            FROM security_events
            ORDER BY id DESC
        """

        events = pd.read_sql_query(query, connection)

    finally:
        connection.close()

    return events


# ============================================================
# 4. REFRESH DASHBOARD
# ============================================================

if st.button("🔄 Refresh Dashboard"):
    st.rerun()


# ============================================================
# 5. LOAD DATA
# ============================================================

try:

    events = load_events()

except requests.exceptions.RequestException as error:

    st.error(
        f"Unable to connect to CANARY API: {error}"
    )

    st.stop()

except Exception as error:

    st.error(
        f"Unable to load security events: {error}"
    )

    st.stop()


# ============================================================
# 6. PREPARE EVENT DATA
# ============================================================

if not events.empty:

    # Ensure columns exist even if older events lack newer fields.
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

    events["risk_level"] = (
        events["risk_level"]
        .fillna("LOW")
        .astype(str)
        .str.upper()
    )

    events["event_type"] = (
        events["event_type"]
        .fillna("Unknown")
        .astype(str)
    )

    events["file_path"] = (
        events["file_path"]
        .fillna("Unknown")
        .astype(str)
    )


# ============================================================
# 7. LIVE SECURITY MONITORING
# ============================================================

st.header("1. Live Security Monitoring")

if events.empty:

    st.info(
        "No security events recorded yet. "
        "Start CANARY monitor.py to generate events."
    )

    total_events = 0
    high_count = 0
    medium_count = 0
    low_count = 0

else:

    total_events = len(events)

    high_count = int(
        (events["risk_level"] == "HIGH").sum()
    )

    medium_count = int(
        (events["risk_level"] == "MEDIUM").sum()
    )

    low_count = int(
        (events["risk_level"] == "LOW").sum()
    )


# ============================================================
# 8. SECURITY METRICS
# ============================================================

col1, col2, col3, col4 = st.columns(4)

col1.metric(
    "Total Events",
    total_events
)

col2.metric(
    "High Risk",
    high_count
)

col3.metric(
    "Medium Risk",
    medium_count
)

col4.metric(
    "Low Risk",
    low_count
)


# ============================================================
# 9. RISK LEVEL DISTRIBUTION
# ============================================================

st.subheader("Risk Level Distribution")

if events.empty:

    st.info(
        "Risk distribution will appear after security events are received."
    )

else:

    risk_distribution = pd.DataFrame({
        "Risk Level": [
            "HIGH",
            "MEDIUM",
            "LOW"
        ],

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
# 10. EVENT HISTORY
# ============================================================

st.header("2. Event History")

if events.empty:

    st.info(
        "No security events recorded yet."
    )

else:

    search = st.text_input(
        "Search by file name or event type"
    )

    filtered_events = events.copy()

    if search:

        filtered_events = filtered_events[
            filtered_events["file_path"].str.contains(
                search,
                case=False,
                na=False
            )
            |
            filtered_events["event_type"].str.contains(
                search,
                case=False,
                na=False
            )
        ]

    display_columns = [
        "event_time",
        "event_type",
        "file_path",
        "risk_points",
        "total_score",
        "risk_level",
        "ml_prediction",
        "detection_method"
    ]

    st.dataframe(
        filtered_events[display_columns],
        width="stretch",
        hide_index=True
    )

    st.caption(
        f"Displaying {len(filtered_events)} of {total_events} events."
    )


st.divider()


# ============================================================
# 11. MACHINE LEARNING EVALUATION
# ============================================================

st.header("3. Machine Learning Evaluation")

st.write(
    "CANARY combines rule-based detection with two machine learning "
    "models: Isolation Forest and Behavioural Random Forest."
)

st.info(
    "The following Isolation Forest evaluation results are based "
    "on synthetic test data, not real-world ransomware samples."
)


# ============================================================
# 12. ISOLATION FOREST
# ============================================================

st.subheader("1. Isolation Forest")

st.caption(
    "An unsupervised anomaly detection model that identifies "
    "unusual file activity patterns."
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
    index=[
        "Actual Normal",
        "Actual Anomaly"
    ],
    columns=[
        "Predicted Normal",
        "Predicted Anomaly"
    ]
)

st.dataframe(
    isolation_matrix,
    width="stretch"
)


col1, col2 = st.columns(2)

col1.metric(
    "Batch Prediction Time",
    "15.859 ms"
)

col2.metric(
    "Average Time Per Record",
    "0.0634 ms"
)


st.divider()


# ============================================================
# 13. BEHAVIOURAL RANDOM FOREST
# ============================================================

st.subheader("2. Behavioural Random Forest")

st.caption(
    "A supervised classification model that analyses file activity "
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
    "Behavioural Random Forest evaluation metrics will be displayed "
    "here after its evaluation results are verified."
)


st.divider()


# ============================================================
# 14. HYBRID DETECTION APPROACH
# ============================================================

st.header("4. Hybrid Detection Approach")

st.write(
    "CANARY uses three complementary detection components:"
)

st.markdown(
    """
    **1. Rule-Based Detection**

    Identifies suspicious file operations using predefined rules,
    activity scores and decoy-file interaction.

    **2. Isolation Forest**

    Identifies unusual file activity using unsupervised anomaly detection.

    **3. Behavioural Random Forest**

    Classifies file activity patterns using a supervised machine learning model.
    """
)

st.success(
    "CANARY combines rule-based detection and machine learning "
    "to provide an early warning of potentially suspicious file activity."
)


# ============================================================
# 15. PROJECT LIMITATIONS
# ============================================================

st.header("5. Limitations")

st.markdown(
    """
    - CANARY is an academic early-warning prototype.
    - Evaluation results are based on synthetic datasets.
    - Detection accuracy may vary with real-world file activity.
    - The prototype does not guarantee prevention of ransomware attacks.
    - Cloud database persistence depends on the hosting configuration.
    """
)


# ============================================================
# 16. FOOTER
# ============================================================

st.divider()

st.caption(
    "CANARY | Behaviour-Based File Monitoring and "
    "Ransomware Early-Warning Prototype"
)

