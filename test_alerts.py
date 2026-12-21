
from contextlib import redirect_stdout
from io import StringIO
from engine.alerts import (
    generate_alert,
    get_alerts,
    clear_alerts
)


def simulate_alert():

    return generate_alert(
        alert_type="Port Scan",
        severity="Medium",
        source_ip="192.168.1.10",
        destination_ip="192.168.1.20",
        description="Potential port scan detected.",
        timestamp=1000.0
    )


def test_generate_alert():

    clear_alerts()

    output = StringIO()

    with redirect_stdout(output):
        alert = simulate_alert()

    assert alert["alert_type"] == "Port Scan"
    assert alert["severity"] == "Medium"
    assert alert["source_ip"] == "192.168.1.10"
    assert alert["destination_ip"] == "192.168.1.20"
    assert alert["description"] == "Potential port scan detected."
    assert alert["timestamp"] == 1000.0

    assert len(get_alerts()) == 1
    assert get_alerts()[0] == alert

    assert "Security Alert!" in output.getvalue()
    assert "Alert Type: Port Scan" in output.getvalue()

    print("Test 1 passed!")


def test_multiple_alerts():

    clear_alerts()

    with redirect_stdout(StringIO()):
        for i in range(5):
            simulate_alert()

    assert len(get_alerts()) == 5

    assert all(
        alert["alert_type"] == "Port Scan"
        for alert in get_alerts()
    )

    print("Test 2 passed!")


def test_alert_isolation():

    clear_alerts()

    with redirect_stdout(StringIO()):
        generated_alert = simulate_alert()

    retrieved_alerts = get_alerts()

    retrieved_alerts[0]["severity"] = "Low"

    assert get_alerts()[0]["severity"] == "Medium"

    generated_alert["severity"] = "High"

    assert get_alerts()[0]["severity"] == "Medium"

    retrieved_alerts.clear()

    assert len(get_alerts()) == 1

    print("Test 3 passed!")


def test_clear_alerts():

    clear_alerts()

    with redirect_stdout(StringIO()):
        for i in range(5):
            simulate_alert()

    assert len(get_alerts()) == 5

    clear_alerts()

    assert len(get_alerts()) == 0

    print("Test 4 passed!")


if __name__ == "__main__":

    test_generate_alert()
    test_multiple_alerts()
    test_alert_isolation()
    test_clear_alerts()

    print("\nAll 4 alert engine tests passed!")
