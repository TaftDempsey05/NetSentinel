
from scapy.all import IP, TCP
from contextlib import redirect_stdout
from io import StringIO
from engine.alerts import get_alerts, clear_alerts
from detectors.syn_flood import (
    detect_syn_flood,
    cleanup_syn_connections,
    syn_connections,
    syn_flood_alerts
)

SOURCE = "192.168.1.10"
DESTINATION = "192.168.1.100"


def simulate_packet(source_ip, destination_ip, destination_port, flags, timestamp):

    packet = IP(
        src=source_ip,
        dst=destination_ip
    ) / TCP(
        dport=destination_port,
        flags=flags
    )

    packet.time = timestamp

    with redirect_stdout(StringIO()):
        detect_syn_flood(packet)


def reset_detector():

    syn_connections.clear()
    syn_flood_alerts.clear()
    clear_alerts()


def test_syn_flood():

    reset_detector()

    for i in range(100):
        simulate_packet(
            SOURCE, DESTINATION, 443 + i, "S", 1000.0 + i * 0.05
        )

    alerts = get_alerts()

    assert len(alerts) == 1
    assert alerts[0]["alert_type"] == "SYN Flood"
    assert alerts[0]["severity"] == "High"
    assert alerts[0]["source_ip"] == SOURCE
    assert alerts[0]["destination_ip"] == DESTINATION

    assert len(syn_connections[DESTINATION]) == 100

    print("Test 1 passed: SYN flood detection")


def test_below_threshold():

    reset_detector()

    for i in range(99):
        simulate_packet(
            SOURCE, DESTINATION, 443, "S", 1000.0 + i * 0.05
        )

    assert len(get_alerts()) == 0
    assert len(syn_connections[DESTINATION]) == 99
    assert len(syn_flood_alerts) == 0

    print("Test 2 passed: Below threshold")


def test_syn_ack():

    reset_detector()

    for i in range(100):
        simulate_packet(
            SOURCE, DESTINATION, 443 + i, "SA", 1000.0 + i * 0.05
        )

    assert len(get_alerts()) == 0
    assert len(syn_connections) == 0
    assert len(syn_flood_alerts) == 0

    print("Test 3 passed: SYN-ACK packets")


def test_slow_syn_traffic():

    reset_detector()

    for i in range(100):
        simulate_packet(
            SOURCE, DESTINATION, 443 + i, "S", 1000.0 + i * 0.6
        )

    assert len(get_alerts()) == 0
    assert len(syn_connections[DESTINATION]) == 17
    assert len(syn_flood_alerts) == 0

    print("Test 4 passed: Slow SYN traffic")


def test_repeated_destination_port():

    reset_detector()

    for i in range(100):
        simulate_packet(
            SOURCE, DESTINATION, 443, "S", 1000.0 + i * 0.05
        )

    assert len(get_alerts()) == 1
    assert len(syn_connections[DESTINATION]) == 100

    print("Test 5 passed: Repeated destination port")


def test_multiple_destinations():

    reset_detector()

    destinations = [DESTINATION, "192.168.1.200"]

    for i in range(50):
        for destination in destinations:
            simulate_packet(
                SOURCE, destination, 443, "S", 1000.0 + i * 0.05
            )

    assert len(get_alerts()) == 0
    assert len(syn_connections) == 2
    assert len(syn_flood_alerts) == 0

    for destination in destinations:
        assert len(syn_connections[destination]) == 50

    print("Test 6 passed: Multiple destinations")


def test_alert_cooldown():

    reset_detector()

    for i in range(200):
        simulate_packet(
            SOURCE, DESTINATION, 443, "S", 1000.0 + i * 0.04
        )

    assert len(get_alerts()) == 1
    assert len(syn_connections[DESTINATION]) == 200

    assert syn_flood_alerts[DESTINATION] == 1000.0 + 99 * 0.04

    print("Test 7 passed: Alert cooldown")


def test_expired_cooldown():

    reset_detector()

    for start_time in [1000.0, 1065.0]:
        for i in range(100):
            simulate_packet(
                SOURCE, DESTINATION, 443, "S", start_time + i * 0.05
            )

    assert len(get_alerts()) == 2
    assert len(syn_connections[DESTINATION]) == 100

    assert syn_flood_alerts[DESTINATION] == 1065.0 + 99 * 0.05

    print("Test 8 passed: Expired cooldown")


def test_inactive_connections():

    reset_detector()

    for i in range(100):
        simulate_packet(
            SOURCE, DESTINATION, 443 + i, "S", 1000.0 + i * 0.05
        )

    assert len(get_alerts()) == 1
    assert len(syn_connections) == 1
    assert len(syn_flood_alerts) == 1

    cleanup_syn_connections(1020.0)

    assert len(syn_connections) == 0
    assert len(syn_flood_alerts) == 1

    cleanup_syn_connections(1070.0)

    assert len(syn_connections) == 0
    assert len(syn_flood_alerts) == 0

    # Cleanup should not delete historical alerts.
    assert len(get_alerts()) == 1

    print("Test 9 passed: Inactive connection cleanup")


def test_multiple_source_ips():

    reset_detector()

    sources = [SOURCE, "192.168.1.20"]

    for i in range(50):
        for source in sources:
            simulate_packet(
                source, DESTINATION, 443, "S", 1000.0 + i * 0.05
            )

    assert len(get_alerts()) == 1
    assert len(syn_connections[DESTINATION]) == 100

    unique_sources = {
        src for src, _ in syn_connections[DESTINATION]
    }

    assert unique_sources == set(sources)

    print("Test 10 passed: Multiple source IPs")


if __name__ == "__main__":

    test_syn_flood()
    test_below_threshold()
    test_syn_ack()
    test_slow_syn_traffic()
    test_repeated_destination_port()
    test_multiple_destinations()
    test_alert_cooldown()
    test_expired_cooldown()
    test_inactive_connections()
    test_multiple_source_ips()

    print("\nAll 10 SYN flood tests passed!")
