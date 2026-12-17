from scapy.all import IP, TCP
from contextlib import redirect_stdout
from io import StringIO
from detectors.syn_flood import (
    detect_syn_flood,
    syn_connections,
    syn_flood_alerts,
    cleanup_syn_connections
)


def simulate_packet(source_ip, destination_ip, destination_port, flags, timestamp):

    packet = IP(
        src=source_ip,
        dst=destination_ip
    ) / TCP(
        dport=destination_port,
        flags=flags
    )

    packet.time = timestamp

    detect_syn_flood(packet)


def reset_detector():
    syn_connections.clear()
    syn_flood_alerts.clear()


def test_syn_flood():

    reset_detector()

    print("\nTest 1: SYN Flood Detection")

    output = StringIO()

    with redirect_stdout(output):

        for i in range(100):

            simulate_packet(
                source_ip="192.168.1.100",
                destination_ip="192.168.1.200",
                destination_port=443 + i,
                flags="S",
                timestamp=1000.0 + i * 0.05
            )

    alert_count = output.getvalue().count(
        "Potential SYN flood detected"
    )

    assert alert_count == 1

    assert len(syn_connections["192.168.1.200"]) == 100

    print("Test 1 passed!")


def test_below_threshold():

    reset_detector()

    print("\nTest 2: Below Threshold")

    output = StringIO()

    with redirect_stdout(output):

        for i in range(99):

            simulate_packet(
                source_ip="192.168.1.100",
                destination_ip="192.168.1.200",
                destination_port=443,
                flags="S",
                timestamp=1000.0 + i * 0.05
            )

    alert_count = output.getvalue().count(
        "Potential SYN flood detected"
    )

    assert alert_count == 0

    print("Test 2 passed!")


def test_syn_ack():

    reset_detector()

    print("\nTest 3: SYN-ACK Packets")

    output = StringIO()

    with redirect_stdout(output):

        for i in range(100):

            simulate_packet(
                source_ip="192.168.1.100",
                destination_ip="192.168.1.200",
                destination_port=443 + i,
                flags="SA",
                timestamp=1000.0 + i * 0.05
            )

    alert_count = output.getvalue().count(
        "Potential SYN flood detected"
    )

    assert alert_count == 0

    assert len(syn_connections) == 0

    print("Test 3 passed!")


def slow_test_syn_flood():

    reset_detector()

    print("\nTest 4: Slow SYN Flood Detection")

    output = StringIO()

    with redirect_stdout(output):

        for i in range(100):

            simulate_packet(
                source_ip="192.168.1.100",
                destination_ip="192.168.1.200",
                destination_port=443 + i,
                flags="S",
                timestamp=1000.0 + i * 0.6
            )

    alert_count = output.getvalue().count(
        "Potential SYN flood detected"
    )

    assert alert_count == 0

    print("Test 4 passed!")


def repeated_destination_port_test():

    reset_detector()

    print("\nTest 5: Repeated Destination Port")

    output = StringIO()

    with redirect_stdout(output):

        for i in range(100):

            simulate_packet(
                source_ip="192.168.1.100",
                destination_ip="192.168.1.200",
                destination_port=443,
                flags="S",
                timestamp=1000.0 + i * 0.05
            )

    alert_count = output.getvalue().count(
        "Potential SYN flood detected"
    )

    assert alert_count == 1

    assert len(syn_connections["192.168.1.200"]) == 100

    print("Test 5 passed!")


def multiple_destinations_test():

    reset_detector()

    print("\nTest 6: Multiple Destination IPs")

    output = StringIO()

    with redirect_stdout(output):

        destinations = ["192.168.1.200", "192.168.1.201"]

        for destination in destinations:

            for i in range(50):

                simulate_packet(
                    source_ip="192.168.1.100",
                    destination_ip=destination,
                    destination_port=443 + i,
                    flags="S",
                    timestamp=1000.0
                )

    alert_count = output.getvalue().count(
        "Potential SYN flood detected"
    )

    assert alert_count == 0, "Separate destinations should be tracked independently."

    for destination in destinations:

        assert len(syn_connections[destination]) == 50

    print("Test 6 passed!")


def alert_cooldown_test():

    reset_detector()

    print("\nTest 7: Alert Cooldown")

    output = StringIO()

    with redirect_stdout(output):

        for i in range(200):

            simulate_packet(
                source_ip="192.168.1.100",
                destination_ip="192.168.1.200",
                destination_port=443,
                flags="S",
                timestamp=1000.0 + i * 0.04
            )

    alert_count = output.getvalue().count(
        "Potential SYN flood detected"
    )

    assert alert_count == 1, "Alert should only be triggered once due to cooldown."

    print("Test 7 passed!")


def expired_connection_cleanup_test():

    reset_detector()

    print("\nTest 8: Expired Cooldown")

    output = StringIO()

    with redirect_stdout(output):

        for timestamp in [1000.0, 1065.0]:

            for port in range(443, 543):

                simulate_packet(
                    source_ip="192.168.1.100",
                    destination_ip="192.168.1.200",
                    destination_port=port,
                    flags="S",
                    timestamp=timestamp
                )

    alert_count = output.getvalue().count(
        "Potential SYN flood detected"
    )

    assert alert_count == 2, "Alert should be triggered twice for two separate bursts."

    print("Test 8 passed!")


def inactive_destination_cleanup_test():

    reset_detector()

    print("\nTest 9: Inactive Destination Cleanup")

    output = StringIO()

    with redirect_stdout(output):

        for i in range(100):

            simulate_packet(
                source_ip="192.168.1.100",
                destination_ip="192.168.1.200",
                destination_port=443 + i,
                flags="S",
                timestamp=1000.0 + i * 0.05
            )

    alert_count = output.getvalue().count(
        "Potential SYN flood detected"
    )

    assert alert_count == 1

    assert len(syn_connections) == 1
    assert len(syn_flood_alerts) == 1

    # Remove expired SYN packet records
    cleanup_syn_connections(1020.0)

    assert len(syn_connections) == 0
    assert len(syn_flood_alerts) == 1

    # Remove expired alert records
    cleanup_syn_connections(1070.0)

    assert len(syn_connections) == 0
    assert len(syn_flood_alerts) == 0

    print("Test 9 passed!")


def multiple_source_ips_test():

    reset_detector()

    print("\nTest 10: Multiple Source IPs")

    output = StringIO()

    with redirect_stdout(output):

        sources = ["192.168.1.100", "192.168.1.101"]

        for i in range(50):

            for source in sources:

                simulate_packet(
                    source_ip=source,
                    destination_ip="192.168.1.200",
                    destination_port=443 + i,
                    flags="S",
                    timestamp=1000.0 + i * 0.05
                )

    alert_count = output.getvalue().count(
        "Potential SYN flood detected"
    )

    assert alert_count == 1

    unique_sources = {
        src for src, _ in syn_connections["192.168.1.200"]
    }

    assert len(unique_sources) == 2

    assert len(syn_connections["192.168.1.200"]) == 100

    print("Test 10 passed!")


if __name__ == "__main__":

    test_syn_flood()
    test_below_threshold()
    test_syn_ack()
    slow_test_syn_flood()
    repeated_destination_port_test()
    multiple_destinations_test()
    alert_cooldown_test()
    expired_connection_cleanup_test()
    inactive_destination_cleanup_test()
    multiple_source_ips_test()

    print("\nAll 10 tests passed!")