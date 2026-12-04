
import sqlite3
from pathlib import Path

import pandas as pd
import streamlit as st


# ==================================================
# DATABASE
# ==================================================

DATABASE_FILE = Path(__file__).resolve().parent / "canary.db"


def load_events():
    connection = sqlite3.connect(DATABASE_FILE)

    try:
        query = """
            SELECT
                id,
                event_time,
                event_type,
                file_path,
                risk_points,
                total_score,
                risk_level
            FROM security_events
            ORDER BY id DESC
        """

        events = pd.read_sql_query(query, connection)

    finally:
        connection.close()

    return events


# ==================================================
# PAGE SETTINGS
# ==================================================

st.set_page_config(
    page_title="CANARY Security Dashboard",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ CANARY Security Dashboard")

st.caption(
    "Behavior-based file monitoring and ransomware early-warning prototype."
)

if st.button("🔄 Refresh Dashboard"):
    st.rerun()


# LOAD EVENTS

try:
    events = load_events()

except Exception as error:
    st.error(f"Unable to load security events: {error}")
    st.stop()


# ==================================================
# 1. LIVE SECURITY MONITORING
# ==================================================

st.header("1. Live Security Monitoring")

total_events = len(events)

if events.empty:
    high_count = 0
    medium_count = 0
    low_count = 0

else:
    risk_levels = events["risk_level"].fillna("").str.upper()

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


# ==================================================
# 2. EVENT HISTORY
# ==================================================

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

    st.dataframe(
        filtered_events[
            [
                "event_time",
                "event_type",
                "file_path",
                "risk_points",
                "total_score",
                "risk_level"
            ]
        ],
        width="stretch",
        hide_index=True
    )


st.divider()


# ==================================================
# 3. MACHINE LEARNING EVALUATION
# ==================================================

st.header("3. Machine Learning Evaluation")

st.write(
    "CANARY evaluates two machine learning models using a "
    "synthetic test dataset."
)


# --------------------------------------------------
# ISOLATION FOREST
# --------------------------------------------------

st.subheader("1. Isolation Forest")

st.caption(
    "Anomaly detection model that identifies unusual file activity."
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


# --------------------------------------------------
# DECOY-AWARE RANDOM FOREST
# --------------------------------------------------

st.subheader("2. Decoy-Aware Random Forest")

st.caption(
    "Supervised classification model that uses file activity "
    "features and the decoy-trigger indicator."
)

col1, col2, col3, col4, col5 = st.columns(5)

col1.metric("Accuracy", "92.0%")
col2.metric("Precision", "83.0%")
col3.metric("Recall", "78.0%")
col4.metric("F1-Score", "0.804")
col5.metric("False Positive Rate", "4.0%")


st.write("Random Forest Confusion Matrix")

random_forest_matrix = pd.DataFrame(
    [
        [192, 8],
        [11, 39]
    ],
    index=["Actual Normal", "Actual Anomaly"],
    columns=["Predicted Normal", "Predicted Anomaly"]
)

st.dataframe(
    random_forest_matrix,
    width="stretch"
)

col1, col2 = st.columns(2)

col1.metric("Batch Prediction Time", "29.418 ms")
col2.metric("Average Time Per Record", "0.1177 ms")


# --------------------------------------------------
# EVALUATION NOTE
# --------------------------------------------------

st.caption(
    "Evaluation results are based on a synthetic test dataset. "
    "The models work together with CANARY's rule-based detection "
    "during live monitoring. Offline evaluation results do not "
    "guarantee real-world ransomware detection accuracy."
)

