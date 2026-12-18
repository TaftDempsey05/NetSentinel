from scapy.all import IP, ICMP, TCP
from contextlib import redirect_stdout
from io import StringIO
from detectors.icmp_flood import (
    detect_icmp_flood,
    cleanup_icmp_connections,
    icmp_connections,
    icmp_flood_alerts
)


def simulate_packet(source_ip, destination_ip, icmp_type, timestamp):

    packet = IP(
        src=source_ip,
        dst=destination_ip
    ) / ICMP(type=icmp_type)

    packet.time = timestamp

    detect_icmp_flood(packet)


def reset_detector():
    icmp_connections.clear()
    icmp_flood_alerts.clear()


def test_icmp_threshold():

    reset_detector()

    print("\nTest 1: ICMP Threshold Detection")

    output = StringIO()

    with redirect_stdout(output):

        for i in range(50):

            simulate_packet(
                source_ip="192.168.1.10",
                destination_ip="192.168.1.100",
                icmp_type=8,
                timestamp=1000.0 + i * 0.1
            )

    alert_count = output.getvalue().count(
        "Potential ICMP flood detected"
    )

    assert alert_count == 1

    assert len(icmp_connections["192.168.1.100"]) == 50

    print("Test 1 passed!")


def test_below_threshold():

    reset_detector()

    print("\nTest 2: Below Threshold")

    output = StringIO()

    with redirect_stdout(output):

        for i in range(49):

            simulate_packet(
                source_ip="192.168.1.10",
                destination_ip="192.168.1.100",
                icmp_type=8,
                timestamp=1000.0 + i * 0.1
            )

    alert_count = output.getvalue().count(
        "Potential ICMP flood detected"
    )

    assert alert_count == 0

    assert len(icmp_connections["192.168.1.100"]) == 49

    assert len(icmp_flood_alerts) == 0

    print("Test 2 passed!")


def test_ignore_echo_replies():

    reset_detector()

    print("\nTest 3: Ignore Echo Replies")

    output = StringIO()

    with redirect_stdout(output):

        for i in range(50):

            simulate_packet(
                source_ip="192.168.1.10",
                destination_ip="192.168.1.100",
                icmp_type=0,
                timestamp=1000.0 + i * 0.1
            )

    alert_count = output.getvalue().count(
        "Potential ICMP flood detected"
    )

    assert alert_count == 0

    assert len(icmp_connections) == 0

    assert len(icmp_flood_alerts) == 0

    print("Test 3 passed!")


def test_tcp_packets():

    reset_detector()

    print("\nTest 4: Non-ICMP Packets")

    output = StringIO()

    with redirect_stdout(output):

        for i in range(50):

            packet = IP(
                src="192.168.1.10",
                dst="192.168.1.100"
            ) / TCP(dport=443)

            packet.time = 1000.0 + i * 0.1

            detect_icmp_flood(packet)

    alert_count = output.getvalue().count(
        "Potential ICMP flood detected"
    )

    assert alert_count == 0

    assert len(icmp_connections) == 0

    assert len(icmp_flood_alerts) == 0

    print("Test 4 passed!")


def test_slow_icmp_traffic():

    reset_detector()

    print("\nTest 5: Slow ICMP Traffic")

    output = StringIO()

    with redirect_stdout(output):

        for i in range(50):

            simulate_packet(
                source_ip="192.168.1.10",
                destination_ip="192.168.1.100",
                icmp_type=8,
                timestamp=1000.0 + i * 1.25
            )

    alert_count = output.getvalue().count(
        "Potential ICMP flood detected"
    )

    assert alert_count == 0

    assert len(icmp_connections["192.168.1.100"]) == 9

    assert len(icmp_flood_alerts) == 0

    print("Test 5 passed!")


def test_multiple_destinations():

    reset_detector()

    print("\nTest 6: Multiple Destinations")

    output = StringIO()

    destinations = [
        "192.168.1.100",
        "192.168.1.200"
    ]

    with redirect_stdout(output):

        for i in range(25):

            for destination in destinations:

                simulate_packet(
                    source_ip="192.168.1.10",
                    destination_ip=destination,
                    icmp_type=8,
                    timestamp=1000.0 + i * 0.1
                )

    alert_count = output.getvalue().count(
        "Potential ICMP flood detected"
    )

    assert alert_count == 0

    assert len(icmp_connections) == 2

    assert len(icmp_connections["192.168.1.100"]) == 25

    assert len(icmp_connections["192.168.1.200"]) == 25

    assert len(icmp_flood_alerts) == 0

    print("Test 6 passed!")


def test_alert_cooldown():

    reset_detector()

    print("\nTest 7: Alert Cooldown")

    output = StringIO()

    with redirect_stdout(output):

        for i in range(100):

            simulate_packet(
                source_ip="192.168.1.10",
                destination_ip="192.168.1.100",
                icmp_type=8,
                timestamp=1000.0 + i * 0.05
            )

    alert_count = output.getvalue().count(
        "Potential ICMP flood detected"
    )

    assert alert_count == 1

    assert len(icmp_connections["192.168.1.100"]) == 100

    assert icmp_flood_alerts["192.168.1.100"] == 1002.45

    print("Test 7 passed!")


def test_expired_cooldown():

    reset_detector()

    print("\nTest 8: Expired Cooldown")

    output = StringIO()

    start_times = [1000.0, 1065.0]

    with redirect_stdout(output):

        for start_time in start_times:

            for i in range(50):

                simulate_packet(
                    source_ip="192.168.1.10",
                    destination_ip="192.168.1.100",
                    icmp_type=8,
                    timestamp=start_time + i * 0.1
                )

    alert_count = output.getvalue().count(
        "Potential ICMP flood detected"
    )

    assert alert_count == 2

    assert len(icmp_connections["192.168.1.100"]) == 50

    assert len(icmp_flood_alerts) == 1

    assert icmp_flood_alerts["192.168.1.100"] == 1069.9

    print("Test 8 passed!")


def test_inactive_connections():

    reset_detector()

    print("\nTest 9: Inactive Connection Cleanup")

    output = StringIO()

    with redirect_stdout(output):

        for i in range(10):

            simulate_packet(
                source_ip="192.168.1.10",
                destination_ip="192.168.1.100",
                icmp_type=8,
                timestamp=1000.0 + i * 0.1
            )

    alert_count = output.getvalue().count(
        "Potential ICMP flood detected"
    )

    assert alert_count == 0

    assert len(icmp_connections["192.168.1.100"]) == 10

    assert len(icmp_flood_alerts) == 0

    # Manually create an alert record to test cleanup
    icmp_flood_alerts["192.168.1.100"] = 1000.0

    # Remove expired packets
    cleanup_icmp_connections(1020.0)

    assert len(icmp_connections) == 0

    # Alert cooldown should still be active
    assert len(icmp_flood_alerts) == 1

    # Remove expired alert cooldown
    cleanup_icmp_connections(1070.0)

    assert len(icmp_flood_alerts) == 0

    print("Test 9 passed!")


def test_different_source_ips():

    reset_detector()

    print("\nTest 10: Multiple Source IPs")

    output = StringIO()

    source_ips = [
        "192.168.1.10",
        "192.168.1.20"
    ]

    with redirect_stdout(output):

        for i in range(25):

            for source in source_ips:

                simulate_packet(
                    source_ip=source,
                    destination_ip="192.168.1.100",
                    icmp_type=8,
                    timestamp=1000.0 + i * 0.1
                )

    alert_count = output.getvalue().count(
        "Potential ICMP flood detected"
    )

    assert alert_count == 1

    assert len(icmp_connections["192.168.1.100"]) == 50

    unique_sources = {
        src for src, _ in icmp_connections["192.168.1.100"]
    }

    assert len(unique_sources) == 2

    assert unique_sources == set(source_ips)

    print("Test 10 passed!")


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
    test_different_source_ips()

    print("\nAll 10 ICMP flood tests passed!")