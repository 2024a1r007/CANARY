
import csv
import time
from pathlib import Path
from datetime import datetime

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler


# ------------------------------------------
# 1. Configuration
# ------------------------------------------

BASE_DIR = Path(__file__).resolve().parent.parent

WATCH_FOLDER = BASE_DIR / "test_files"

OUTPUT_FILE = BASE_DIR / "data" / "behavior_events.csv"

DECOY_NAME = "canary_decoy.txt"

DEBOUNCE_SECONDS = 0.5


# ------------------------------------------
# 2. Prepare CSV file
# ------------------------------------------

def prepare_csv():

    OUTPUT_FILE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    if not OUTPUT_FILE.exists():

        with OUTPUT_FILE.open(
            "w",
            newline="",
            encoding="utf-8"
        ) as file:

            writer = csv.writer(file)

            writer.writerow([
                "timestamp",
                "hour",
                "event_type",
                "file_name",
                "decoy_triggered"
            ])

    print("Behaviour data file ready.")
    print(f"Saving events to: {OUTPUT_FILE}")


# ------------------------------------------
# 3. Save event metadata
# ------------------------------------------

def save_event(event_type, file_path):

    file_name = Path(file_path).name

    now = datetime.now()

    is_decoy = int(
        file_name.casefold() == DECOY_NAME.casefold()
    )

    with OUTPUT_FILE.open(
        "a",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.writer(file)

        writer.writerow([
            now.isoformat(timespec="seconds"),
            now.hour,
            event_type,
            file_name,
            is_decoy
        ])

    print(
        f"Recorded: {event_type} | "
        f"{file_name} | Hour: {now.hour}"
    )


# ------------------------------------------
# 4. Monitor file activity
# ------------------------------------------

class BehaviourHandler(FileSystemEventHandler):

    def __init__(self):

        super().__init__()

        self.last_events = {}

    def record(self, event_type, file_path):

        if not file_path:
            return

        file_name = Path(file_path).name

        if not file_name:
            return

        key = (event_type, str(file_path).casefold())

        now = time.monotonic()

        previous = self.last_events.get(key)

        if (
            previous is not None
            and now - previous < DEBOUNCE_SECONDS
        ):
            return

        self.last_events[key] = now

        save_event(event_type, file_path)

    def on_created(self, event):

        if not event.is_directory:

            self.record(
                "File created",
                event.src_path
            )

    def on_modified(self, event):

        if not event.is_directory:

            self.record(
                "File modified",
                event.src_path
            )

    def on_deleted(self, event):

        if not event.is_directory:

            self.record(
                "File deleted",
                event.src_path
            )

    def on_moved(self, event):

        if not event.is_directory:

            self.record(
                "File renamed or moved",
                event.dest_path
            )


# ------------------------------------------
# 5. Start data collection
# ------------------------------------------

if __name__ == "__main__":

    if not WATCH_FOLDER.is_dir():

        raise FileNotFoundError(
            f"Test folder not found: {WATCH_FOLDER}"
        )

    prepare_csv()

    observer = Observer()

    handler = BehaviourHandler()

    observer.schedule(
        handler,
        str(WATCH_FOLDER),
        recursive=False
    )

    observer.start()

    print("\nCANARY Behaviour Data Collection Started")
    print(f"Monitoring: {WATCH_FOLDER}")
    print("Monitoring file creation, modification,")
    print("deletion and rename/move events.")
    print("Only file metadata is collected.")
    print("Press Ctrl+C to stop.")

    try:

        while True:
            time.sleep(1)

    except KeyboardInterrupt:

        print("\nStopping behaviour collection...")

        observer.stop()

    finally:

        observer.join()

        print("Behaviour data collection stopped.")
