
from scapy.all import IP, ICMP, TCP
from contextlib import redirect_stdout
from io import StringIO
from engine.alerts import get_alerts, clear_alerts
from detectors.icmp_flood import (
    detect_icmp_flood,
    cleanup_icmp_connections,
    icmp_connections,
    icmp_flood_alerts
)

SOURCE = "192.168.1.10"
DESTINATION = "192.168.1.100"


def simulate_packet(source_ip, destination_ip, icmp_type, timestamp):

    packet = IP(
        src=source_ip,
        dst=destination_ip
    ) / ICMP(type=icmp_type)

    packet.time = timestamp

    with redirect_stdout(StringIO()):
        detect_icmp_flood(packet)


def reset_detector():

    icmp_connections.clear()
    icmp_flood_alerts.clear()
    clear_alerts()


def test_icmp_threshold():

    reset_detector()

    for i in range(50):
        simulate_packet(
            SOURCE, DESTINATION, 8, 1000.0 + i * 0.1
        )

    alerts = get_alerts()

    assert len(alerts) == 1
    assert alerts[0]["alert_type"] == "ICMP Flood"
    assert alerts[0]["severity"] == "High"
    assert alerts[0]["source_ip"] == SOURCE
    assert alerts[0]["destination_ip"] == DESTINATION

    assert len(icmp_connections[DESTINATION]) == 50

    print("Test 1 passed: ICMP threshold detection")


def test_below_threshold():

    reset_detector()

    for i in range(49):
        simulate_packet(
            SOURCE, DESTINATION, 8, 1000.0 + i * 0.1
        )

    assert len(get_alerts()) == 0
    assert len(icmp_connections[DESTINATION]) == 49
    assert len(icmp_flood_alerts) == 0

    print("Test 2 passed: Below threshold")


def test_ignore_echo_replies():

    reset_detector()

    for i in range(50):
        simulate_packet(
            SOURCE, DESTINATION, 0, 1000.0 + i * 0.1
        )

    assert len(get_alerts()) == 0
    assert len(icmp_connections) == 0
    assert len(icmp_flood_alerts) == 0

    print("Test 3 passed: Ignore Echo Replies")


def test_tcp_packets():

    reset_detector()

    for i in range(50):

        packet = IP(
            src=SOURCE,
            dst=DESTINATION
        ) / TCP(dport=443)

        packet.time = 1000.0 + i * 0.1

        with redirect_stdout(StringIO()):
            detect_icmp_flood(packet)

    assert len(get_alerts()) == 0
    assert len(icmp_connections) == 0
    assert len(icmp_flood_alerts) == 0

    print("Test 4 passed: Non-ICMP packets")


def test_slow_icmp_traffic():

    reset_detector()

    for i in range(50):
        simulate_packet(
            SOURCE, DESTINATION, 8, 1000.0 + i * 1.25
        )

    assert len(get_alerts()) == 0
    assert len(icmp_connections[DESTINATION]) == 9
    assert len(icmp_flood_alerts) == 0

    print("Test 5 passed: Slow ICMP traffic")


def test_multiple_destinations():

    reset_detector()

    destinations = [DESTINATION, "192.168.1.200"]

    for i in range(25):
        for destination in destinations:
            simulate_packet(
                SOURCE, destination, 8, 1000.0 + i * 0.1
            )

    assert len(get_alerts()) == 0
    assert len(icmp_connections) == 2
    assert len(icmp_flood_alerts) == 0

    for destination in destinations:
        assert len(icmp_connections[destination]) == 25

    print("Test 6 passed: Multiple destinations")


def test_alert_cooldown():

    reset_detector()

    for i in range(100):
        simulate_packet(
            SOURCE, DESTINATION, 8, 1000.0 + i * 0.05
        )

    assert len(get_alerts()) == 1
    assert len(icmp_connections[DESTINATION]) == 100

    assert icmp_flood_alerts[DESTINATION] == 1000.0 + 49 * 0.05

    print("Test 7 passed: Alert cooldown")


def test_expired_cooldown():

    reset_detector()

    for start_time in [1000.0, 1065.0]:
        for i in range(50):
            simulate_packet(
                SOURCE, DESTINATION, 8, start_time + i * 0.1
            )

    assert len(get_alerts()) == 2
    assert len(icmp_connections[DESTINATION]) == 50
    assert len(icmp_flood_alerts) == 1

    assert icmp_flood_alerts[DESTINATION] == 1065.0 + 49 * 0.1

    print("Test 8 passed: Expired cooldown")


def test_inactive_connections():

    reset_detector()

    for i in range(10):
        simulate_packet(
            SOURCE, DESTINATION, 8, 1000.0 + i * 0.1
        )

    assert len(get_alerts()) == 0
    assert len(icmp_connections[DESTINATION]) == 10

    icmp_flood_alerts[DESTINATION] = 1000.0

    cleanup_icmp_connections(1020.0)

    assert len(icmp_connections) == 0
    assert len(icmp_flood_alerts) == 1

    cleanup_icmp_connections(1070.0)

    assert len(icmp_flood_alerts) == 0
    assert len(get_alerts()) == 0

    print("Test 9 passed: Inactive connection cleanup")


def test_multiple_source_ips():

    reset_detector()

    sources = [SOURCE, "192.168.1.20"]

    for i in range(25):
        for source in sources:
            simulate_packet(
                source, DESTINATION, 8, 1000.0 + i * 0.1
            )

    assert len(get_alerts()) == 1
    assert len(icmp_connections[DESTINATION]) == 50

    unique_sources = {
        src for src, _ in icmp_connections[DESTINATION]
    }

    assert unique_sources == set(sources)

    print("Test 10 passed: Multiple source IPs")


if __name__ == "__main__":

    test_icmp_threshold()
    test_below_threshold()
    test_ignore_echo_replies()
    test_tcp_packets()
    test_slow_icmp_traffic()
    test_multiple_destinations()
    test_alert_cooldown()
    test_expired_cooldown()
    test_inactive_connections()
    test_multiple_source_ips()

    print("\nAll 10 ICMP flood tests passed!")
