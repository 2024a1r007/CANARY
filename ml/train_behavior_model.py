
import joblib
import pandas as pd

from pathlib import Path

from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report
)


# ------------------------------------------
# 1. File paths
# ------------------------------------------

BASE_DIR = Path(__file__).resolve().parent.parent

DATA_FILE = BASE_DIR / "data" / "behavior_training_dataset.csv"

MODEL_FILE = BASE_DIR / "ml" / "behavior_model.pkl"


# ------------------------------------------
# 2. Features used by the model
# ------------------------------------------

FEATURES = [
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

TARGET = "label"


# ------------------------------------------
# 3. Load and validate dataset
# ------------------------------------------

print("\nLoading behavioural dataset...")

if not DATA_FILE.exists():
    raise FileNotFoundError(
        f"Dataset not found: {DATA_FILE}"
    )

data = pd.read_csv(DATA_FILE)

required_columns = FEATURES + [TARGET]

missing_columns = [
    column for column in required_columns
    if column not in data.columns
]

if missing_columns:
    raise ValueError(
        f"Missing columns: {missing_columns}"
    )

data = data.dropna(subset=required_columns)

X = data[FEATURES]
y = data[TARGET].astype(int)

if set(y.unique()) != {0, 1}:
    raise ValueError(
        "Dataset must contain both labels: 0 and 1."
    )

print("Dataset loaded successfully.")
print(f"Total records: {len(data)}")

print("\nClass distribution:")
print(y.value_counts().sort_index())


# ------------------------------------------
# 4. Split training and testing data
# ------------------------------------------

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.25,
    random_state=42,
    stratify=y
)

print("\nTraining records:", len(X_train))
print("Testing records:", len(X_test))


# ------------------------------------------
# 5. Train Random Forest classifier
# ------------------------------------------

print("\nTraining Behavioural Random Forest...")

model = RandomForestClassifier(
    n_estimators=200,
    max_depth=12,
    class_weight="balanced",
    random_state=42,
    n_jobs=-1
)

model.fit(X_train, y_train)

print("Training completed.")


# ------------------------------------------
# 6. Evaluate model
# ------------------------------------------

predictions = model.predict(X_test)

accuracy = accuracy_score(y_test, predictions)

precision = precision_score(
    y_test, predictions, zero_division=0
)

recall = recall_score(
    y_test, predictions, zero_division=0
)

f1 = f1_score(
    y_test, predictions, zero_division=0
)

matrix = confusion_matrix(
    y_test,
    predictions,
    labels=[0, 1]
)

tn, fp, fn, tp = matrix.ravel()

false_positive_rate = (
    fp / (fp + tn)
    if (fp + tn) > 0 else 0
)


# ------------------------------------------
# 7. Display evaluation results
# ------------------------------------------

print("\n===================================")
print("BEHAVIOURAL MODEL EVALUATION")
print("===================================")

print(f"Accuracy:  {accuracy * 100:.2f}%")
print(f"Precision: {precision * 100:.2f}%")
print(f"Recall:    {recall * 100:.2f}%")
print(f"F1 Score:  {f1:.4f}")

print(
    f"False Positive Rate: "
    f"{false_positive_rate * 100:.2f}%"
)

print("\nConfusion Matrix:")
print(matrix)

print("\nClassification Report:")
print(
    classification_report(
        y_test,
        predictions,
        target_names=["Normal", "Suspicious"],
        zero_division=0
    )
)


# ------------------------------------------
# 8. Feature importance
# ------------------------------------------

print("\nFeature Importance:")

importance = pd.Series(
    model.feature_importances_,
    index=FEATURES
).sort_values(ascending=False)

print(importance)


# ------------------------------------------
# 9. Save separate model
# ------------------------------------------

joblib.dump(model, MODEL_FILE)

print("\n===================================")
print("MODEL SAVED SUCCESSFULLY")
print("===================================")

print(f"Saved at: {MODEL_FILE}")
print("Existing CANARY models were not modified.")
