
import csv
import math
import random
from pathlib import Path
from collections import Counter

# ------------------------------------------
# 1. Configuration
# ------------------------------------------

random.seed(42)

BASE_DIR = Path(__file__).resolve().parent.parent

OUTPUT_FILE = BASE_DIR / "data" / "behavior_training_dataset.csv"

NORMAL_RECORDS = 800
SUSPICIOUS_RECORDS = 200

WINDOW_SECONDS = 10


# ------------------------------------------
# 2. Generate one activity window
# ------------------------------------------

def create_record(
    scenario,
    hour,
    modifications,
    creations,
    deletions,
    renames,
    decoy_triggered,
    label
):

    total_activity = (
        modifications + creations + deletions + renames
    )

    unique_files = (
        random.randint(1, min(total_activity, 8))
        if total_activity > 0 else 0
    )

    return {
        "hour": hour,
        "hour_sin": round(
            math.sin(2 * math.pi * hour / 24), 4
        ),
        "hour_cos": round(
            math.cos(2 * math.pi * hour / 24), 4
        ),
        "modifications": modifications,
        "creations": creations,
        "deletions": deletions,
        "renames": renames,
        "total_activity": total_activity,
        "unique_files": unique_files,
        "activity_rate": round(
            total_activity / WINDOW_SECONDS, 4
        ),
        "decoy_triggered": decoy_triggered,
        "scenario": scenario,
        "label": label
    }


# ------------------------------------------
# 3. Generate normal behaviour
# ------------------------------------------

def generate_normal_records():

    records = []

    for _ in range(NORMAL_RECORDS):

        scenario = random.choice([
            "ordinary_editing",
            "normal_file_creation",
            "bulk_editing",
            "file_organization",
            "busy_work_session",
            "late_session"
        ])

        # Normal activity can happen at different hours.
        if scenario == "late_session":
            hour = random.choice([0, 1, 2, 3, 4, 5])
        else:
            hour = random.randint(6, 23)

        if scenario == "ordinary_editing":

            m = random.randint(0, 5)
            c = random.randint(0, 2)
            d = random.randint(0, 1)
            r = random.randint(0, 1)

        elif scenario == "normal_file_creation":

            m = random.randint(0, 3)
            c = random.randint(1, 5)
            d = random.randint(0, 1)
            r = random.randint(0, 1)

        elif scenario == "bulk_editing":

            m = random.randint(6, 16)
            c = random.randint(0, 3)
            d = random.randint(0, 2)
            r = random.randint(0, 2)

        elif scenario == "file_organization":

            m = random.randint(0, 3)
            c = random.randint(0, 2)
            d = random.randint(0, 2)
            r = random.randint(3, 10)

        elif scenario == "busy_work_session":

            m = random.randint(3, 10)
            c = random.randint(1, 4)
            d = random.randint(0, 2)
            r = random.randint(0, 3)

        else:  # late_session

            m = random.randint(1, 6)
            c = random.randint(0, 3)
            d = random.randint(0, 1)
            r = random.randint(0, 2)

        records.append(
            create_record(
                scenario, hour, m, c, d, r, 0, 0
            )
        )

    return records


# ------------------------------------------
# 4. Generate unusual behaviour
# ------------------------------------------

def generate_suspicious_records():

    records = []

    for _ in range(SUSPICIOUS_RECORDS):

        scenario = random.choice([
            "rapid_modifications",
            "mass_file_deletion",
            "mass_renaming",
            "mixed_activity_burst",
            "decoy_interaction",
            "unusual_hour_burst"
        ])

        # Most unusual-hour examples are at night,
        # but unusual behaviour can also occur in daytime.
        if scenario == "unusual_hour_burst":
            hour = random.choice([0, 1, 2, 3, 4, 5])
        else:
            hour = random.randint(6, 23)

        if scenario == "rapid_modifications":

            m = random.randint(12, 35)
            c = random.randint(0, 5)
            d = random.randint(0, 4)
            r = random.randint(0, 5)
            decoy = 0

        elif scenario == "mass_file_deletion":

            m = random.randint(1, 8)
            c = random.randint(0, 2)
            d = random.randint(5, 20)
            r = random.randint(0, 4)
            decoy = 0

        elif scenario == "mass_renaming":

            m = random.randint(1, 8)
            c = random.randint(0, 2)
            d = random.randint(0, 3)
            r = random.randint(8, 20)
            decoy = 0

        elif scenario == "mixed_activity_burst":

            m = random.randint(5, 18)
            c = random.randint(2, 8)
            d = random.randint(2, 8)
            r = random.randint(2, 10)
            decoy = 0

        elif scenario == "decoy_interaction":

            m = random.randint(0, 5)
            c = random.randint(0, 2)
            d = random.randint(0, 2)
            r = random.randint(0, 3)
            decoy = 1

        else:  # unusual_hour_burst

            m = random.randint(8, 20)
            c = random.randint(1, 5)
            d = random.randint(1, 6)
            r = random.randint(1, 6)
            decoy = 0

        records.append(
            create_record(
                scenario, hour, m, c, d, r, decoy, 1
            )
        )

    return records


# ------------------------------------------
# 5. Create and save dataset
# ------------------------------------------

if __name__ == "__main__":

    records = (
        generate_normal_records()
        + generate_suspicious_records()
    )

    random.shuffle(records)

    fieldnames = list(records[0].keys())

    OUTPUT_FILE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with OUTPUT_FILE.open(
        "w",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames
        )

        writer.writeheader()
        writer.writerows(records)

    counts = Counter(
        record["scenario"] for record in records
    )

    print("\nSynthetic behavioural dataset created.")
    print("----------------------------------------")
    print(f"Total records: {len(records)}")
    print(f"Normal records: {NORMAL_RECORDS}")
    print(f"Suspicious records: {SUSPICIOUS_RECORDS}")

    print("\nScenario distribution:")

    for scenario, count in sorted(counts.items()):
        print(f"{scenario}: {count}")

    print(f"\nSaved to: {OUTPUT_FILE}")
