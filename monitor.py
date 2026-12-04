import ctypes
import threading
import time
import math

from pathlib import Path
from collections import deque
from datetime import datetime

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

import requests
import joblib
import pandas as pd


# ==========================================================
# 1. CONFIGURATION
# ==========================================================

BASE_DIR = Path(__file__).resolve().parent

TEST_FOLDER = BASE_DIR / "test_files"

MODEL_FILE = BASE_DIR / "ml" / "canary_model.pkl"

CLASSIFIER_FILE = (
    BASE_DIR / "ml" / "canary_decoy_classifier.pkl"
)

BEHAVIOR_MODEL_FILE = (
    BASE_DIR / "ml" / "behavior_model.pkl"
)

DECOY_NAME = "canary_decoy.txt"

API_URL = "http://127.0.0.1:8000/events"

TIME_WINDOW_SECONDS = 10

EVENT_THRESHOLD = 10

DEBOUNCE_SECONDS = 1.0

BEHAVIOR_ALERT_COOLDOWN_SECONDS = 30


# Existing rule-based risk points.
# File creation is recorded but adds no rule-based points.

RISK_POINTS = {
    "File modified": 1,
    "File renamed or moved": 2,
    "File deleted": 2,
    "Decoy file affected": 5,
    "File created": 0
}


# Original ML model features.

FEATURE_NAMES = [
    "modifications",
    "renames",
    "deletions",
    "activity_rate"
]

CLASSIFIER_FEATURE_NAMES = FEATURE_NAMES + [
    "decoy_triggered"
]


# Behavioural model features.
# Keep this order exactly the same as the training script.

BEHAVIOR_FEATURE_NAMES = [
    "hour_sin",
    "hour_cos",
    "modifications",
    "creations",
    "deletions",
    "renames",
    "total_activity",
    "unique_files",
    "activity_rate"
]


# ==========================================================
# 2. LOAD THE TRAINED MODELS
# ==========================================================

if not MODEL_FILE.exists():

    raise FileNotFoundError(
        f"Isolation Forest model not found: {MODEL_FILE}\n"
        "Run python ml/train_model.py first."
    )


if not CLASSIFIER_FILE.exists():

    raise FileNotFoundError(
        f"Decoy-Aware Random Forest model not found: "
        f"{CLASSIFIER_FILE}\n"
        "Run python ml/train_model.py first."
    )


ml_model = joblib.load(MODEL_FILE)

decoy_classifier = joblib.load(CLASSIFIER_FILE)

print("CANARY Isolation Forest loaded successfully.")

print("CANARY Decoy-Aware Random Forest loaded successfully.")


# Behavioural model is loaded separately.

behavior_model = None

if BEHAVIOR_MODEL_FILE.exists():

    behavior_model = joblib.load(
        BEHAVIOR_MODEL_FILE
    )

    print(
        "CANARY Behavioural ML model loaded successfully."
    )

else:

    print(
        "WARNING: Behavioural ML model not found."
    )

    print(
        "Behavioural detection will be disabled."
    )


# ==========================================================
# 3. STORE RECENT FILE EVENTS
# ==========================================================

# Each event stores:
# (time, risk points, event type, file path)

recent_events = deque()


# ==========================================================
# 4. WINDOWS POPUP ALERTS
# ==========================================================

def show_windows_alert():

    message = (
        "CANARY SECURITY ALERT!\n\n"
        "Decoy file activity has been detected.\n\n"
        "CANARY detected an interaction with "
        "the decoy file.\n\n"
        "Please investigate the activity."
    )

    try:

        ctypes.windll.user32.MessageBoxW(
            0,
            message,
            "CANARY - DECOY ALERT",
            0x10
        )

    except Exception as error:

        print("POPUP ERROR:", error)


def show_behavior_alert():

    message = (
        "CANARY BEHAVIOURAL SECURITY ALERT!\n\n"
        "Unusual file activity has been detected.\n\n"
        "The Behavioural ML model identified "
        "a suspicious activity pattern.\n\n"
        "Please investigate the activity."
    )

    try:

        ctypes.windll.user32.MessageBoxW(
            0,
            message,
            "CANARY - BEHAVIOURAL ALERT",
            0x30
        )

    except Exception as error:

        print("BEHAVIOUR POPUP ERROR:", error)


def activate_decoy_response():

    try:

        print(
            "AUTOMATIC RESPONSE: "
            "Displaying decoy security alert."
        )

        threading.Thread(
            target=show_windows_alert,
            daemon=True
        ).start()

        return True

    except Exception as error:

        print("ALERT ERROR:", error)

        return False


def activate_behavior_response():

    try:

        print(
            "BEHAVIOURAL RESPONSE: "
            "Displaying suspicious activity alert."
        )

        threading.Thread(
            target=show_behavior_alert,
            daemon=True
        ).start()

        return True

    except Exception as error:

        print("BEHAVIOUR ALERT ERROR:", error)

        return False


# ==========================================================
# 5. RULE-BASED RISK CALCULATION
# ==========================================================

def get_risk_level(
    score,
    rapid_activity=False,
    decoy_affected=False
):

    if decoy_affected or score >= 6 or rapid_activity:

        return "HIGH"

    elif score >= 3:

        return "MEDIUM"

    return "LOW"


# ==========================================================
# 6. ORIGINAL ML FEATURE EXTRACTION
# ==========================================================

def extract_features(now):

    modifications = sum(
        1 for item in recent_events
        if item[2] == "File modified"
    )

    renames = sum(
        1 for item in recent_events
        if item[2] == "File renamed or moved"
    )

    deletions = sum(
        1 for item in recent_events
        if item[2] == "File deleted"
    )

    if recent_events:

        duration = max(
            now - recent_events[0][0],
            1.0
        )

    else:

        duration = 1.0

    total_activity = (
        modifications + renames + deletions
    )

    activity_rate = total_activity / duration

    return [
        modifications,
        renames,
        deletions,
        activity_rate
    ]


# ==========================================================
# 7. ORIGINAL ISOLATION FOREST + DECOY RANDOM FOREST
# ==========================================================

def predict_anomaly(features, is_decoy):

    isolation_data = pd.DataFrame(
        [features],
        columns=FEATURE_NAMES
    )

    classifier_features = features + [
        int(is_decoy)
    ]

    classifier_data = pd.DataFrame(
        [classifier_features],
        columns=CLASSIFIER_FEATURE_NAMES
    )

    start_time = time.perf_counter()

    # Model 1: Isolation Forest

    isolation_prediction = ml_model.predict(
        isolation_data
    )[0]

    anomaly_score = ml_model.decision_function(
        isolation_data
    )[0]

    # Model 2: Decoy-Aware Random Forest

    classifier_prediction = decoy_classifier.predict(
        classifier_data
    )[0]

    detection_time = (
        time.perf_counter() - start_time
    ) * 1000

    if (
        isolation_prediction == -1
        or classifier_prediction == 1
    ):

        ml_prediction = "ANOMALY"

    else:

        ml_prediction = "NORMAL"

    classifier_result = (
        "ANOMALY"
        if classifier_prediction == 1
        else "NORMAL"
    )

    return (
        ml_prediction,
        float(anomaly_score),
        detection_time,
        classifier_result
    )


# ==========================================================
# 8. BEHAVIOURAL FEATURE EXTRACTION
# ==========================================================

def extract_behavior_features():

    current_hour = datetime.now().hour

    hour_sin = math.sin(
        2 * math.pi * current_hour / 24
    )

    hour_cos = math.cos(
        2 * math.pi * current_hour / 24
    )

    modifications = 0

    creations = 0

    deletions = 0

    renames = 0

    unique_files = set()

    for item in recent_events:

        event_type = item[2]

        file_path = item[3]

        unique_files.add(file_path.casefold())

        if event_type in (
            "File modified",
            "Decoy file affected"
        ):

            modifications += 1

        elif event_type == "File created":

            creations += 1

        elif event_type == "File deleted":

            deletions += 1

        elif event_type == "File renamed or moved":

            renames += 1

    total_activity = (
        modifications
        + creations
        + deletions
        + renames
    )

    activity_rate = (
        total_activity / TIME_WINDOW_SECONDS
    )

    features = [
        hour_sin,
        hour_cos,
        modifications,
        creations,
        deletions,
        renames,
        total_activity,
        len(unique_files),
        activity_rate
    ]

    behavior_data = pd.DataFrame(
        [features],
        columns=BEHAVIOR_FEATURE_NAMES
    )

    return behavior_data


# ==========================================================
# 9. BEHAVIOURAL ML PREDICTION
# ==========================================================

def predict_behavior():

    if behavior_model is None:

        return "NOT_RUN", None, 0.0

    behavior_data = extract_behavior_features()

    start_time = time.perf_counter()

    prediction = behavior_model.predict(
        behavior_data
    )[0]

    detection_time = (
        time.perf_counter() - start_time
    ) * 1000

    if int(prediction) == 1:

        behavior_result = "ANOMALY"

    else:

        behavior_result = "NORMAL"

    return (
        behavior_result,
        int(prediction),
        detection_time
    )


# ==========================================================
# 10. HYBRID DETECTION
# ==========================================================

def get_hybrid_result(
    rule_level,
    ml_prediction,
    behavior_prediction,
    is_decoy
):

    if is_decoy:

        final_level = "HIGH"

        detection_method = "DECOY"

    elif rule_level == "HIGH":

        final_level = "HIGH"

        detection_method = "RULE_BASED"

    elif behavior_prediction == "ANOMALY":

        final_level = "MEDIUM"

        detection_method = "BEHAVIORAL_ML"

    elif (
        ml_prediction == "ANOMALY"
        and rule_level == "MEDIUM"
    ):

        final_level = "HIGH"

        detection_method = "HYBRID"

    elif ml_prediction == "ANOMALY":

        final_level = "MEDIUM"

        detection_method = "ML_ANOMALY"

    elif rule_level == "MEDIUM":

        final_level = "MEDIUM"

        detection_method = "RULE_BASED"

    else:

        final_level = "LOW"

        detection_method = "RULE_BASED"

    return final_level, detection_method


# ==========================================================
# 11. SEND EVENT TO FASTAPI
# ==========================================================

def send_event_to_api(
    event_type,
    file_path,
    points,
    score,
    risk_level,
    rule_level,
    ml_prediction,
    anomaly_score,
    is_decoy,
    detection_method,
    detection_time
):

    data = {
        "event_type": event_type,
        "file_path": str(file_path),
        "risk_points": points,
        "total_score": score,
        "risk_level": risk_level,
        "rule_risk_level": rule_level,
        "ml_prediction": ml_prediction,
        "ml_anomaly_score": anomaly_score,
        "decoy_triggered": is_decoy,
        "detection_method": detection_method,
        "detection_time_ms": detection_time
    }

    try:

        response = requests.post(
            API_URL,
            json=data,
            timeout=3
        )

        response.raise_for_status()

        print(
            f"API: Event saved "
            f"(ID: {response.json()['event_id']})"
        )

    except requests.RequestException as error:

        print(
            f"API ERROR: Event could not be saved: {error}"
        )


# ==========================================================
# 12. FILE SYSTEM EVENT HANDLER
# ==========================================================

class CanaryHandler(FileSystemEventHandler):

    def __init__(self):

        super().__init__()

        self.last_event_times = {}

        self.debounce_seconds = DEBOUNCE_SECONDS

        self.last_behavior_alert_time = 0.0

    # ------------------------------------------------------
    # MAIN EVENT PROCESSING
    # ------------------------------------------------------

    def report_event(self, event_type, file_path):

        file_path = str(
            Path(file_path).resolve()
        )

        file_name = Path(file_path).name

        # Identify decoy file.

        is_decoy = (
            file_name.casefold() == DECOY_NAME.casefold()
        )

        # --------------------------------------------------
        # DUPLICATE EVENT FILTER
        # --------------------------------------------------

        normalized_path = file_path.casefold()

        event_key = (
            event_type,
            normalized_path
        )

        current_time = time.monotonic()

        last_time = self.last_event_times.get(
            event_key
        )

        if (
            last_time is not None
            and current_time - last_time
            < self.debounce_seconds
        ):

            print(
                f"DUPLICATE IGNORED: "
                f"{Path(file_path).name}"
            )

            return

        self.last_event_times[event_key] = current_time

        # --------------------------------------------------
        # DECOY EVENT RESPONSE
        # --------------------------------------------------

        if is_decoy:

            activate_decoy_response()

            stored_type = "Decoy file affected"

            points = RISK_POINTS[stored_type]

        else:

            stored_type = event_type

            points = RISK_POINTS.get(
                event_type,
                0
            )

        # --------------------------------------------------
        # ADD EVENT TO ROLLING WINDOW
        # --------------------------------------------------

        now = time.time()

        recent_events.append(
            (
                now,
                points,
                stored_type,
                file_path
            )
        )

        while (
            recent_events
            and now - recent_events[0][0]
            > TIME_WINDOW_SECONDS
        ):

            recent_events.popleft()

        # --------------------------------------------------
        # RULE-BASED RISK
        # --------------------------------------------------

        current_score = sum(
            item[1] for item in recent_events
        )

        rapid_activity = (
            len(recent_events) >= EVENT_THRESHOLD
        )

        rule_level = get_risk_level(
            current_score,
            rapid_activity=rapid_activity,
            decoy_affected=is_decoy
        )

        # --------------------------------------------------
        # ORIGINAL ML MODELS
        # --------------------------------------------------

        features = extract_features(now)

        try:

            (
                original_ml_prediction,
                anomaly_score,
                original_detection_time,
                classifier_prediction
            ) = predict_anomaly(
                features,
                is_decoy
            )

        except Exception as error:

            print(f"ORIGINAL ML ERROR: {error}")

            original_ml_prediction = "NOT_RUN"

            classifier_prediction = "NOT_RUN"

            anomaly_score = None

            original_detection_time = None

        # --------------------------------------------------
        # BEHAVIOURAL ML MODEL
        # --------------------------------------------------

        try:

            (
                behavior_prediction,
                behavior_label,
                behavior_detection_time
            ) = predict_behavior()

        except Exception as error:

            print(f"BEHAVIOURAL ML ERROR: {error}")

            behavior_prediction = "NOT_RUN"

            behavior_label = None

            behavior_detection_time = None

        # --------------------------------------------------
        # COMBINE ML PREDICTIONS
        # --------------------------------------------------

        if (
            original_ml_prediction == "ANOMALY"
            or behavior_prediction == "ANOMALY"
        ):

            combined_ml_prediction = "ANOMALY"

        elif (
            original_ml_prediction == "NORMAL"
            and behavior_prediction in ("NORMAL", "NOT_RUN")
        ):

            combined_ml_prediction = "NORMAL"

        else:

            combined_ml_prediction = "NOT_RUN"

        # --------------------------------------------------
        # FINAL HYBRID RISK
        # --------------------------------------------------

        final_level, detection_method = get_hybrid_result(
            rule_level,
            original_ml_prediction,
            behavior_prediction,
            is_decoy
        )

        # --------------------------------------------------
        # BEHAVIOURAL POPUP WITH COOLDOWN
        # --------------------------------------------------

        current_monotonic_time = time.monotonic()

        if (
            behavior_prediction == "ANOMALY"
            and not is_decoy
            and (
                current_monotonic_time
                - self.last_behavior_alert_time
                >= BEHAVIOR_ALERT_COOLDOWN_SECONDS
            )
        ):

            activate_behavior_response()

            self.last_behavior_alert_time = (
                current_monotonic_time
            )

        # --------------------------------------------------
        # DISPLAY EVENT DETAILS
        # --------------------------------------------------

        print("\n========== CANARY EVENT ==========")

        print(f"Event: {stored_type}")

        print(f"File: {file_path}")

        print(f"Points added: +{points}")

        print(f"Recent risk score: {current_score}")

        print(f"Rule-based risk: {rule_level}")

        print(
            f"Original ML prediction: "
            f"{original_ml_prediction}"
        )

        print(
            f"Random Forest prediction: "
            f"{classifier_prediction}"
        )

        print(
            f"Behavioural ML prediction: "
            f"{behavior_prediction}"
        )

        print(
            f"Behavioural ML label: "
            f"{behavior_label}"
        )

        print(
            f"Combined ML prediction: "
            f"{combined_ml_prediction}"
        )

        print(f"ML anomaly score: {anomaly_score}")

        print(f"Final risk level: {final_level}")

        print(f"Detection method: {detection_method}")

        print(
            f"Events in last 10 seconds: "
            f"{len(recent_events)}"
        )

        if original_detection_time is not None:

            print(
                f"Original ML detection time: "
                f"{original_detection_time:.4f} ms"
            )

        if behavior_detection_time is not None:

            print(
                f"Behavioural ML detection time: "
                f"{behavior_detection_time:.4f} ms"
            )

        if is_decoy:

            print(
                "ALERT: Decoy file activity detected."
            )

        if rapid_activity:

            print(
                "ALERT: Rapid file activity detected."
            )

        if behavior_prediction == "ANOMALY":

            print(
                "ALERT: Behavioural ML detected "
                "unusual activity."
            )

        if original_ml_prediction == "ANOMALY":

            print(
                "ALERT: Original ML models detected "
                "anomalous activity."
            )

        # --------------------------------------------------
        # COMBINED DETECTION TIME
        # --------------------------------------------------

        detection_times = []

        if original_detection_time is not None:

            detection_times.append(
                original_detection_time
            )

        if behavior_detection_time is not None:

            detection_times.append(
                behavior_detection_time
            )

        if detection_times:

            total_detection_time = sum(
                detection_times
            )

        else:

            total_detection_time = None

        # --------------------------------------------------
        # SEND EVENT TO FASTAPI
        # --------------------------------------------------

        send_event_to_api(
            stored_type,
            file_path,
            points,
            current_score,
            final_level,
            rule_level,
            combined_ml_prediction,
            anomaly_score,
            is_decoy,
            detection_method,
            total_detection_time
        )

        print("==================================")

    # ------------------------------------------------------
    # FILE CREATED
    # ------------------------------------------------------

    def on_created(self, event):

        if not event.is_directory:

            self.report_event(
                "File created",
                event.src_path
            )

    # ------------------------------------------------------
    # FILE MODIFIED
    # ------------------------------------------------------

    def on_modified(self, event):

        if not event.is_directory:

            self.report_event(
                "File modified",
                event.src_path
            )

    # ------------------------------------------------------
    # FILE DELETED
    # ------------------------------------------------------

    def on_deleted(self, event):

        if not event.is_directory:

            self.report_event(
                "File deleted",
                event.src_path
            )

    # ------------------------------------------------------
    # FILE RENAMED OR MOVED
    # ------------------------------------------------------

    def on_moved(self, event):

        if not event.is_directory:

            self.report_event(
                "File renamed or moved",
                event.dest_path
            )


# ==========================================================
# 13. START CANARY MONITORING
# ==========================================================

if __name__ == "__main__":

    if not TEST_FOLDER.is_dir():

        print("ERROR: test_files folder not found.")

        raise SystemExit(1)

    observer = Observer()

    event_handler = CanaryHandler()

    observer.schedule(
        event_handler,
        str(TEST_FOLDER),
        recursive=False
    )

    observer.start()

    print("\nCANARY hybrid monitoring started.")

    print(f"Watching: {TEST_FOLDER}")

    print("\nDetection methods:")

    print("- Rule-based detection")

    print("- Isolation Forest anomaly detection")

    print("- Decoy-Aware Random Forest classification")

    if behavior_model is not None:

        print("- Behavioural ML anomaly detection")

    print("- Hybrid detection")

    print(
        f"\nRolling window: "
        f"{TIME_WINDOW_SECONDS} seconds"
    )

    print(
        f"Duplicate filtering: "
        f"{DEBOUNCE_SECONDS} second(s)"
    )

    print("\nAutomatic decoy popup: ENABLED")

    print("Behavioural anomaly popup: ENABLED")

    print("Folder locking: DISABLED")

    print("Password protection response: DISABLED")

    print("\nUse only dummy files in this test folder.")

    print("Press Ctrl+C to stop.")

    try:

        while True:

            time.sleep(1)

    except KeyboardInterrupt:

        observer.stop()

        print("\nCANARY monitoring stopped.")

    finally:

        observer.join()
