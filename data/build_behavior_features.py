
import csv
import math
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path


# ------------------------------------------
# 1. File paths and configuration
# ------------------------------------------

BASE_DIR = Path(__file__).resolve().parent.parent

INPUT_FILE = BASE_DIR / "data" / "behavior_events.csv"

OUTPUT_FILE = BASE_DIR / "data" / "behavior_features.csv"

WINDOW_SECONDS = 10


# ------------------------------------------
# 2. Read recorded events
# ------------------------------------------

def read_events():

    events = []

    if not INPUT_FILE.exists():
        raise FileNotFoundError(
            f"Behaviour event file not found: {INPUT_FILE}"
        )

    with INPUT_FILE.open(
        "r",
        newline="",
        encoding="utf-8"
    ) as file:

        reader = csv.DictReader(file)

        for row in reader:

            try:
                timestamp = datetime.fromisoformat(
                    row["timestamp"]
                )

                events.append({
                    "timestamp": timestamp,
                    "event_type": row["event_type"],
                    "file_name": row["file_name"],
                    "decoy_triggered": int(
                        row["decoy_triggered"]
                    )
                })

            except (ValueError, KeyError, TypeError):
                print("Skipping an invalid event row.")

    events.sort(key=lambda event: event["timestamp"])

    return events


# ------------------------------------------
# 3. Group events into 10-second windows
# ------------------------------------------

def extract_features(events):

    windows = defaultdict(list)

    for event in events:

        timestamp = event["timestamp"]

        window_second = (
            timestamp.second // WINDOW_SECONDS
        ) * WINDOW_SECONDS

        window_start = timestamp.replace(
            second=window_second,
            microsecond=0
        )

        windows[window_start].append(event)

    feature_records = []

    for window_start, window_events in sorted(
        windows.items()
    ):

        modifications = 0
        creations = 0
        deletions = 0
        renames = 0

        decoy_triggered = 0

        file_names = set()

        for event in window_events:

            event_type = event["event_type"]

            if event_type == "File modified":
                modifications += 1

            elif event_type == "File created":
                creations += 1

            elif event_type == "File deleted":
                deletions += 1

            elif event_type == "File renamed or moved":
                renames += 1

            decoy_triggered = max(
                decoy_triggered,
                event["decoy_triggered"]
            )

            file_names.add(event["file_name"])

        total_activity = (
            modifications
            + creations
            + deletions
            + renames
        )

        activity_rate = (
            total_activity / WINDOW_SECONDS
        )

        hour = window_start.hour

        # Cyclical representation of the hour.
        hour_sin = math.sin(2 * math.pi * hour / 24)
        hour_cos = math.cos(2 * math.pi * hour / 24)

        feature_records.append({

            "window_start": window_start.isoformat(),

            "hour": hour,

            "hour_sin": round(hour_sin, 4),

            "hour_cos": round(hour_cos, 4),

            "modifications": modifications,

            "creations": creations,

            "deletions": deletions,

            "renames": renames,

            "total_activity": total_activity,

            "unique_files": len(file_names),

            "activity_rate": round(activity_rate, 4),

            "decoy_triggered": decoy_triggered

        })

    return feature_records


# ------------------------------------------
# 4. Save behavioural features
# ------------------------------------------

def save_features(records):

    if not records:
        print("No events available to process.")
        return

    fieldnames = list(records[0].keys())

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

    print("\nBehavioural feature extraction completed.")

    print(f"Total activity windows: {len(records)}")

    print(f"Output file: {OUTPUT_FILE}")


# ------------------------------------------
# 5. Main program
# ------------------------------------------

if __name__ == "__main__":

    events = read_events()

    print(f"Total events read: {len(events)}")

    records = extract_features(events)

    save_features(records)
