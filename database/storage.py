import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent / "netsentinel.db"

def initialize_database():

    connection = sqlite3.connect(DB_PATH)

    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY,
            alert_type TEXT NOT NULL,
            severity TEXT NOT NULL,
            source_ip TEXT NOT NULL,
            destination_ip TEXT NOT NULL,
            description TEXT NOT NULL,
            timestamp REAL NOT NULL
        )
    """)

    connection.commit()
    connection.close()

def save_alert(alert):

    connection = sqlite3.connect(DB_PATH)

    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO alerts (
            alert_type,
            severity,
            source_ip,
            destination_ip,
            description,
            timestamp
        )
        VALUES (?, ?, ?, ?, ?, ?)
    """, (
        alert["alert_type"],
        alert["severity"],
        alert["source_ip"],
        alert["destination_ip"],
        alert["description"],
        alert["timestamp"]
    ))

    connection.commit()
    connection.close()

def get_all_alerts():

    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row

    cursor = connection.cursor()

    cursor.execute("""
        SELECT * FROM alerts
        ORDER BY timestamp DESC, id DESC
    """)

    rows = cursor.fetchall()

    alerts = [dict(row) for row in rows]

    connection.close()

    return alerts 

def get_alerts_by_severity(severity):

    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row

    cursor = connection.cursor()

    cursor.execute("""
        SELECT * FROM alerts
        WHERE severity = ?
        ORDER BY timestamp DESC, id DESC
    """, (severity,))

    rows = cursor.fetchall()

    alerts = [dict(row) for row in rows]

    connection.close()

    return alerts 

def get_alerts_by_type(alert_type):
    
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row

    cursor = connection.cursor()

    cursor.execute("""
        SELECT * FROM alerts
        WHERE alert_type = ?
        ORDER BY timestamp DESC, id DESC
    """, (alert_type,))

    rows = cursor.fetchall()

    alerts = [dict(row) for row in rows]

    connection.close()

    return alerts 

def get_total_alert_count():

    connection = sqlite3.connect(DB_PATH)
    
    cursor = connection.cursor()

    cursor.execute("""
        SELECT COUNT(*) FROM alerts;
    """)

    result = cursor.fetchone()
    count = result[0]

    connection.close()

    return count

def get_alert_counts_by_severity():

    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row

    cursor = connection.cursor()

    cursor.execute("""
        SELECT severity, COUNT(*) AS count
        FROM alerts
        GROUP BY severity;
    """)

    rows = cursor.fetchall()

    alerts = {
        row["severity"]: row["count"]
        for row in rows
    }

    connection.close()

    return alerts 

def get_alert_counts_by_type():

    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row

    cursor = connection.cursor()

    cursor.execute("""
        SELECT alert_type, COUNT(*) AS count
        FROM alerts
        GROUP BY alert_type;
    """)

    rows = cursor.fetchall()

    alerts = {
        row["alert_type"]: row["count"]
        for row in rows
    }

    connection.close()

    return alerts 

def get_top_source_ips(limit=5):

    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row

    cursor = connection.cursor()

    cursor.execute("""
        SELECT source_ip, COUNT(*) AS count
        FROM alerts
        GROUP BY source_ip
        ORDER BY count DESC
        LIMIT ?;
    """, (limit,))

    rows = cursor.fetchall()

    alerts = [dict(row) for row in rows]

    connection.close()

    return alerts 

def get_top_destination_ips(limit=5):

    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row

    cursor = connection.cursor()

    cursor.execute("""
        SELECT destination_ip, COUNT(*) AS count
        FROM alerts
        GROUP BY destination_ip
        ORDER BY count DESC
        LIMIT ?;
    """, (limit,))

    rows = cursor.fetchall()

    alerts = [dict(row) for row in rows]

    connection.close()

    return alerts 






if __name__ == "__main__":
    initialize_database()

    print("\nAll Alerts:")
    print(get_all_alerts())

    print("\nMedium Severity Alerts:")
    print(get_alerts_by_severity("Medium"))

    print("\nPort Scan Alerts:")
    print(get_alerts_by_type("Port Scan"))

    print("\nTotal Alerts:")
    print(get_total_alert_count())

    print("\nAlert Counts by Severity:")
    print(get_alert_counts_by_severity())

    print("\nAlert Counts by Type:")
    print(get_alert_counts_by_type())

    print("\nTop Source IPs:")
    print(get_top_source_ips())

    alert = {
        "alert_type": "Syn Flood",
        "severity": "High",
        "source_ip": "192.168.1.10",
        "destination_ip": "192.168.1.20",
        "description": "Potential syn flood detected.",
        "timestamp": 1000.0
    }

    save_alert(alert)

    print("Database initialized successfully!")
    print("Alert Saved!")