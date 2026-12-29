from dashboard.app import app
from database import storage
from pathlib import Path
from tempfile import TemporaryDirectory


def simulate_alert():

    return {
        "alert_type": "Port Scan",
        "severity": "Medium",
        "source_ip": "192.168.1.10",
        "destination_ip": "192.168.1.20",
        "description": "Potential port scan detected.",
        "timestamp": 1000.0
    }

def test_dashboard_load(client):

    response = client.get("/")

    assert response.status_code == 200
    assert b"NetSentinel" in response.data

    print("Test 1 passed!")

def test_alert_display(client):

    response = client.get("/")

    assert response.status_code == 200
    assert b"Port Scan" in response.data
    assert b"192.168.1.10" in response.data

    print("Test 2 passed!")

def test_alert_filtering(client):

    response = client.get("/?severity=High")

    assert response.status_code == 200
    assert b"Potential port scan detected." not in response.data

    print("Test 3 passed!")

def test_csv_download(client):

    response = client.get("/download")

    assert response.status_code == 200
    assert response.mimetype == "text/csv"
    assert b"Port Scan" in response.data

    print("Test 4 passed!")

if __name__ == "__main__":

    original_path = storage.DB_PATH

    try:
        with TemporaryDirectory() as directory:

            storage.DB_PATH = Path(directory) / "test.db"

            storage.initialize_database()
            storage.save_alert(simulate_alert())

            app.testing = True

            with app.test_client() as client:

               test_dashboard_load(client)
               test_alert_display(client)
               test_alert_filtering(client)
               test_csv_download(client)
            
            print("\nAll 4 dashboard tests passed!")

    finally:
        storage.DB_PATH = original_path 


