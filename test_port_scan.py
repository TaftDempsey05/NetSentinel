
from scapy.all import IP, TCP
from contextlib import redirect_stdout
from io import StringIO
from engine.alerts import get_alerts, clear_alerts
from detectors.port_scanner import (
    detect_port_scan,
    connections,
    last_alerts
)

SOURCE = "192.168.1.100"
DESTINATION = "192.168.1.200"
KEY = (SOURCE, DESTINATION)


def simulate_scan(source_ip, destination_ip, destination_port, flags, timestamp):

    packet = IP(
        src=source_ip,
        dst=destination_ip
    ) / TCP(
        dport=destination_port,
        flags=flags
    )

    packet.time = timestamp

    with redirect_stdout(StringIO()):
        detect_port_scan(packet)


def reset_detector():

    connections.clear()
    last_alerts.clear()
    clear_alerts()


def test_normal_port_scan():

    reset_detector()

    for port in range(20, 30):
        simulate_scan(SOURCE, DESTINATION, port, "S", 1000.0)

    alerts = get_alerts()

    assert len(alerts) == 1
    assert alerts[0]["alert_type"] == "Port Scan"
    assert alerts[0]["severity"] == "Medium"
    assert alerts[0]["source_ip"] == SOURCE
    assert alerts[0]["destination_ip"] == DESTINATION

    assert len(connections[KEY]) == 10
    assert last_alerts[KEY] == 1000.0

    print("Test 1 passed: Normal port scan")


def test_below_threshold():

    reset_detector()

    for port in range(20, 29):
        simulate_scan(SOURCE, DESTINATION, port, "S", 1000.0)

    assert len(get_alerts()) == 0
    assert len(connections[KEY]) == 9
    assert len(last_alerts) == 0

    print("Test 2 passed: Below threshold")


def test_repeated_port_scan_detection():

    reset_detector()

    for i in range(100):
        simulate_scan(
            SOURCE, DESTINATION, 443, "S", 1000.0 + i * 0.1
        )

    assert len(get_alerts()) == 0
    assert len(connections[KEY]) == 1
    assert len(last_alerts) == 0

    print("Test 3 passed: Repeated destination port")


def test_slow_port_scan_detection():

    reset_detector()

    for i in range(15):
        simulate_scan(
            SOURCE, DESTINATION, 443 + i, "S", 1000.0 + i * 7
        )

    assert len(get_alerts()) == 0
    assert len(connections[KEY]) == 5
    assert len(last_alerts) == 0

    print("Test 4 passed: Slow port scan")


def test_syn_ack():

    reset_detector()

    for port in range(20, 30):
        simulate_scan(SOURCE, DESTINATION, port, "SA", 1000.0)

    assert len(get_alerts()) == 0
    assert len(connections) == 0
    assert len(last_alerts) == 0

    print("Test 5 passed: SYN-ACK packets")


def test_multiple_source_ips():

    reset_detector()

    source_ips = [SOURCE, "192.168.1.101"]

    for source in source_ips:
        for port in range(20, 25):
            simulate_scan(source, DESTINATION, port, "S", 1000.0)

    assert len(get_alerts()) == 0
    assert len(connections) == 2
    assert len(last_alerts) == 0

    assert all(
        len(ports) == 5
        for ports in connections.values()
    )

    print("Test 6 passed: Multiple source IPs")


def test_alert_cooldown():

    reset_detector()

    for i in range(100):
        simulate_scan(
            SOURCE, DESTINATION, 443 + i, "S", 1000.0 + i * 0.1
        )

    assert len(get_alerts()) == 1
    assert last_alerts[KEY] == 1000.0 + 9 * 0.1

    print("Test 7 passed: Alert cooldown")


def test_expired_cooldown():

    reset_detector()

    for timestamp in [1000.0, 1065.0]:
        for port in range(20, 30):
            simulate_scan(SOURCE, DESTINATION, port, "S", timestamp)

    assert len(get_alerts()) == 2
    assert last_alerts[KEY] == 1065.0

    print("Test 8 passed: Expired cooldown")


if __name__ == "__main__":

    test_normal_port_scan()
    test_below_threshold()
    test_repeated_port_scan_detection()
    test_slow_port_scan_detection()
    test_syn_ack()
    test_multiple_source_ips()
    test_alert_cooldown()
    test_expired_cooldown()

    print("\nAll 8 port scan tests passed!")
