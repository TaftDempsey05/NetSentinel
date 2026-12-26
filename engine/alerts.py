from datetime import datetime
from database.storage import initialize_database, save_alert

alert_history = []

database_logging_enabled = False


def generate_alert(
    alert_type,
    severity,
    source_ip,
    destination_ip,
    description,
    timestamp
):

    alert = {
        "alert_type": alert_type,
        "severity": severity,
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "description": description,
        "timestamp": timestamp
    }

    if database_logging_enabled:

        save_alert(alert)

    alert_history.append(alert)

    print("Security Alert!")
    print(f"Alert Type: {alert_type}")
    print(f"Alert Severity: {severity}")
    print(f"Source IP: {source_ip}")
    print(f"Destination IP: {destination_ip}")
    print(f"Alert Description: {description}")
    print(f"Timestamp: {datetime.fromtimestamp(timestamp)}")

    return alert.copy()


def get_alerts():

    alert_copy = [
        alert.copy() for alert in alert_history
    ]

    return alert_copy


def clear_alerts():

    alert_history.clear()

def enable_database_logging():

    global database_logging_enabled

    initialize_database()

    database_logging_enabled = True


