
import time
import joblib
import pandas as pd

from pathlib import Path

from sklearn.ensemble import (
    IsolationForest,
    RandomForestClassifier
)

from sklearn.model_selection import train_test_split

from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    precision_score,
    recall_score,
    f1_score,
)


# ------------------------------------------
# 1. File paths and features
# ------------------------------------------

PROJECT_DIR = Path(__file__).resolve().parent.parent

DATA_FILE = PROJECT_DIR / "data" / "canary_dataset.csv"

MODEL_FILE = PROJECT_DIR / "ml" / "canary_model.pkl"

CLASSIFIER_FILE = (
    PROJECT_DIR / "ml" / "canary_decoy_classifier.pkl"
)


# Features for Isolation Forest
IF_FEATURES = [
    "modifications",
    "renames",
    "deletions",
    "activity_rate",
]


# Features for supervised classifier
CLASSIFIER_FEATURES = [
    "modifications",
    "renames",
    "deletions",
    "activity_rate",
    "decoy_triggered",
]


# ------------------------------------------
# 2. Evaluation helper
# ------------------------------------------

def evaluate_model(actual, predicted, model_name):

    tn, fp, fn, tp = confusion_matrix(
        actual,
        predicted,
        labels=[0, 1]
    ).ravel()

    false_positive_rate = (
        fp / (fp + tn)
        if (fp + tn)
        else 0.0
    )

    print(f"\n=== {model_name} Evaluation ===")

    print("\nConfusion Matrix:")
    print("[[TN, FP], [FN, TP]]")

    print([
        [int(tn), int(fp)],
        [int(fn), int(tp)]
    ])

    print("\nSuspicious Activity Metrics:")

    print(
        f"Precision: "
        f"{precision_score(actual, predicted, zero_division=0):.3f}"
    )

    print(
        f"Recall: "
        f"{recall_score(actual, predicted, zero_division=0):.3f}"
    )

    print(
        f"F1-score: "
        f"{f1_score(actual, predicted, zero_division=0):.3f}"
    )

    print(
        f"False-positive rate: "
        f"{false_positive_rate:.3f}"
    )

    print("\nClassification Report:")

    print(
        classification_report(
            actual,
            predicted,
            labels=[0, 1],
            target_names=["Normal", "Suspicious"],
            zero_division=0
        )
    )


# ------------------------------------------
# 3. Train both ML models
# ------------------------------------------

def main():

    data = pd.read_csv(DATA_FILE)

    print("CANARY dataset loaded.")
    print(f"Total records: {len(data)}")

    # --------------------------------------
    # MODEL 1: ISOLATION FOREST
    # --------------------------------------

    print("\nTraining Isolation Forest...")

    normal_data = data[data["label"] == 0]

    train_normal, held_out_normal = train_test_split(
        normal_data,
        test_size=0.25,
        random_state=42
    )

    suspicious_data = data[data["label"] == 1]

    if_test_data = pd.concat(
        [held_out_normal, suspicious_data],
        ignore_index=True
    ).sample(
        frac=1,
        random_state=42
    ).reset_index(drop=True)

    isolation_model = IsolationForest(
        n_estimators=100,
        contamination=0.10,
        random_state=42
    )

    isolation_model.fit(
        train_normal[IF_FEATURES]
    )

    start_time = time.perf_counter()

    if_predictions = isolation_model.predict(
        if_test_data[IF_FEATURES]
    )

    if_time = time.perf_counter() - start_time

    if_predicted = (
        if_predictions == -1
    ).astype(int)

    if_actual = if_test_data["label"].astype(int)

    joblib.dump(
        isolation_model,
        MODEL_FILE
    )

    evaluate_model(
        if_actual,
        if_predicted,
        "ISOLATION FOREST"
    )

    print(f"Isolation Forest saved: {MODEL_FILE}")

    print(
        f"Batch prediction time: "
        f"{if_time * 1000:.3f} ms"
    )


    # --------------------------------------
    # MODEL 2: RANDOM FOREST CLASSIFIER
    # --------------------------------------

    print("\nTraining Decoy-Aware Random Forest...")

    X = data[CLASSIFIER_FEATURES]

    y = data["label"].astype(int)

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.25,
        random_state=42,
        stratify=y
    )

    classifier_model = RandomForestClassifier(
        n_estimators=200,
        class_weight="balanced",
        random_state=42
    )

    classifier_model.fit(
        X_train,
        y_train
    )

    start_time = time.perf_counter()

    classifier_predictions = classifier_model.predict(
        X_test
    )

    classifier_time = time.perf_counter() - start_time

    evaluate_model(
        y_test,
        classifier_predictions,
        "DECOY-AWARE RANDOM FOREST"
    )

    joblib.dump(
        classifier_model,
        CLASSIFIER_FILE
    )

    print(f"\nRandom Forest saved: {CLASSIFIER_FILE}")

    print(
        f"Test records containing decoy activity: "
        f"{int(X_test['decoy_triggered'].sum())}"
    )

    print(
        f"Batch prediction time: "
        f"{classifier_time * 1000:.3f} ms"
    )

    print(
        f"Average prediction time per record: "
        f"{classifier_time / len(X_test) * 1000:.4f} ms"
    )

    print("\nBoth CANARY ML models trained successfully.")


if __name__ == "__main__":
    main()


