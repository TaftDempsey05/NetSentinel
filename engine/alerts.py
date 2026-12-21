from datetime import datetime

alert_history = []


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