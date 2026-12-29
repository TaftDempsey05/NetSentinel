from flask import Flask, render_template
from database.storage import initialize_database
from reports.reporting import generate_security_summary
from database.storage import initialize_database, get_all_alerts
from datetime import datetime
from flask import Flask, render_template, request
from flask import send_file
from reports.reporting import export_alerts_to_csv
from io import BytesIO
from tempfile import TemporaryDirectory
from pathlib import Path

app = Flask(__name__)

@app.route("/", methods=["GET"])

def dashboard():

    severity = request.args.get("severity", "")
    alert_type = request.args.get("alert_type", "")
    source_ip = request.args.get("source_ip", "").strip()
    destination_ip = request.args.get("destination_ip", "").strip()

    alerts = get_all_alerts()

    if severity:
        alerts = [
            alert for alert in alerts
            if alert["severity"] == severity
        ]

    if alert_type:
        alerts = [
            alert for alert in alerts
            if alert["alert_type"] == alert_type
        ]

    if source_ip:
        alerts = [
            alert for alert in alerts
            if alert["source_ip"] in source_ip
        ]

    if destination_ip:
        alerts = [
            alert for alert in alerts
            if destination_ip in alert["destination_ip"]
        ]

    for alert in alerts:
        alert["timestamp"] = datetime.fromtimestamp(
            alert["timestamp"]
        ).strftime("%Y-%m-%d %H:%M:%S")

    summary = generate_security_summary()
    return render_template('index.html', summary=summary, alerts=alerts, severity=severity, alert_type=alert_type, source_ip=source_ip, destination_ip=destination_ip)

@app.route("/download", methods=["Get"])

def download_alerts():

    with TemporaryDirectory() as directory: 

        filename = Path(directory) / "alerts.csv"

        filepath = export_alerts_to_csv(filename)

        data = BytesIO(filepath.read_bytes())

    return send_file(
        data,
        mimetype="text/csv",
        as_attachment=True,
        download_name="network_alerts.csv"
    )



if __name__ == "__main__":

    initialize_database()

    app.run(host="127.0.0.1", port=5000)