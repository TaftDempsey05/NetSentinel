import csv
from pathlib import Path
from datetime import datetime

from database.storage import (
    initialize_database,
    get_all_alerts,
    get_total_alert_count,
    get_alert_counts_by_severity,
    get_alert_counts_by_type,
    get_top_source_ips,
    get_top_destination_ips
)


def generate_security_summary():

    summary = {
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "total_alerts": get_total_alert_count(),
        "alert_counts_by_severity": get_alert_counts_by_severity(),
        "alert_counts_by_type": get_alert_counts_by_type(),
        "top_source_ips": get_top_source_ips(),
        "top_destination_ips": get_top_destination_ips()
    }

    return summary


def print_security_report():

    summary = generate_security_summary()

    print("========== NetSentinel Security Report ==========")

    print(f"\nGenerated At: {summary['generated_at']}")
    print(f"Total Alerts: {summary['total_alerts']}")

    print("\nAlerts by Severity:")

    for severity, count in summary["alert_counts_by_severity"].items():
        print(f"{severity}: {count}")

    print("\nAlerts by Type:")

    for alert_type, count in summary["alert_counts_by_type"].items():
        print(f"{alert_type}: {count}")

    print("\nTop Source IPs:")

    for source in summary["top_source_ips"]:
        print(f"{source['source_ip']}: {source['count']} alerts")

    print("\nTop Destination IPs")

    for destination in summary["top_destination_ips"]:
        print(f"{destination['destination_ip']}: {destination['count']} alerts")

    print("\n=================================================")


def export_alerts_to_csv(filename="alerts.csv"):

    alerts = get_all_alerts()

    fieldnames = [
        "id",
        "alert_type",
        "severity",
        "source_ip",
        "destination_ip",
        "description",
        "timestamp"
    ]

    with open(filename, "w", newline="", encoding="utf-8") as file:

        writer = csv.DictWriter(file, fieldnames=fieldnames)

        writer.writeheader()

        writer.writerows(alerts)

    print(f"Alerts exported successfully to {filename}")

    return Path(filename).resolve()


if __name__ == "__main__":

    initialize_database()

    print_security_report()

    export_alerts_to_csv()