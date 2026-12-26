import csv
from tempfile import TemporaryDirectory
from pathlib import Path
from database import storage
from reports.reporting import (
    generate_security_summary,
    export_alerts_to_csv
)

def simulate_alert():

    return {
        "alert_type": "Port Scan",
        "severity": "Medium",
        "source_ip": "192.168.1.10",
        "destination_ip": "192.168.1.20",
        "description": "Potential Port Scan Detected!",
        "timestamp": 1000.0
    }

def test_save_alert():

    storage.save_alert(simulate_alert())

    assert storage.get_total_alert_count() == 1
    assert storage.get_all_alerts()[0]["alert_type"] == "Port Scan"

    print("Test 1 passed!")

def test_filter_alerts():

  assert len(storage.get_alerts_by_severity("Medium")) == 1
  assert len(storage.get_alerts_by_severity("High")) == 0
  assert len(storage.get_alerts_by_type("Port Scan")) == 1

  print("Test 2 passed!")

    

def test_security_statistics():

    summary = generate_security_summary()

    assert summary["total_alerts"] == 1
    assert summary["alert_counts_by_severity"]["Medium"] == 1
    assert summary["alert_counts_by_type"]["Port Scan"] == 1

    print("Test 3 passed!")

def test_csv_export(directory):

    filename = Path(directory) / "test_alerts.csv"

    export_alerts_to_csv(filename)

    assert filename.exists()

    with open(filename, newline="", encoding="utf-8") as file:
        rows = list(csv.DictReader(file))

    assert len(rows) == 1
    assert rows[0]["alert_type"] == "Port Scan"
    assert rows[0]["severity"] == "Medium"

    print("Test 4 passed!")

if __name__ == "__main__":

    original_path = storage.DB_PATH

    try:
        with TemporaryDirectory() as directory:

            storage.DB_PATH = Path(directory) / "test.db"

            storage.initialize_database()

            test_save_alert()
            test_filter_alerts()
            test_security_statistics()
            test_csv_export(directory)

            print("\nAll 4 tests passed!")

    finally:
        storage.DB_PATH = original_path
