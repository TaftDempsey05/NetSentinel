from scapy.all import IP, TCP
from contextlib import redirect_stdout
from io import StringIO
from detectors.port_scanner import (
    detect_port_scan,
    connections,
    last_alerts,
)


def simulate_scan(source_ip, destination_ip, destination_port, flags, timestamp):

    packet = IP(
        src=source_ip,
        dst=destination_ip
    ) / TCP(
        dport=destination_port,
        flags=flags
    )

    packet.time = timestamp

    detect_port_scan(packet)


def reset_detector():
    connections.clear()
    last_alerts.clear()


def test_normal_port_scan():

    reset_detector()

    print("\nTest 1: Normal port scan")

    for port in range(20, 30):

        simulate_scan(
            "192.168.1.100",
            "192.168.1.200",
            port,
            "S",
            1000.0
        )

    assert len(last_alerts) == 1

    print("Test 1 passed!")


def test_below_threshold():

    reset_detector()

    print("\nTest 2: Below threshold")

    for port in range(20, 29):

        simulate_scan(
            "192.168.1.100",
            "192.168.1.200",
            port,
            "S",
            1000.0
        )

    assert len(last_alerts) == 0

    print("Test 2 passed!")


def test_repeated_port_scan_detection():

    reset_detector()

    print("\nTest 3: Repeated Port Scan Detection")

    for i in range(100):

        simulate_scan(
            source_ip="192.168.1.100",
            destination_ip="192.168.1.200",
            destination_port=443,
            flags="S",
            timestamp=1000.0 + i * 0.1
        )

    assert len(last_alerts) == 0, "Repeated ports should not trigger an alert."

    connection_key = ("192.168.1.100", "192.168.1.200")

    assert len(connections[connection_key]) == 1

    print("Test 3 passed: Repeated port scan detection works correctly.")


def test_slow_port_scan_detection():

    reset_detector()

    print("\nTest 4: Slow Port Scan Detection")

    for i in range(15):

        simulate_scan(
            source_ip="192.168.1.100",
            destination_ip="192.168.1.200",
            destination_port=443 + i,
            flags="S",
            timestamp=1000.0 + i * 7
        )

    assert len(last_alerts) == 0, "Slow scans should not trigger an alert."

    connection_key = ("192.168.1.100", "192.168.1.200")

    assert len(connections[connection_key]) == 5

    print("Test 4 passed: Slow port scan detection works correctly.")


def syn_ack_test():

    reset_detector()

    print("\nTest 5: SYN-ACK Test")

    for port in range(20, 30):

        simulate_scan(
            source_ip="192.168.1.100",
            destination_ip="192.168.1.200",
            destination_port=port,
            flags="SA",
            timestamp=1000.0
        )

    assert len(last_alerts) == 0, "SYN-ACK packets should not trigger port scan detection."

    assert len(connections) == 0

    print("Test 5 passed!")


def multiple_source_ips_test():

    reset_detector()

    print("\nTest 6: Multiple Source IPs Test")

    source_ips = ["192.168.1.100", "192.168.1.101"]

    for source in source_ips:

        for port in range(20, 25):

            simulate_scan(
                source_ip=source,
                destination_ip="192.168.1.200",
                destination_port=port,
                flags="S",
                timestamp=1000.0
            )

    assert len(last_alerts) == 0, "Activity from different sources should not be combined."

    print("Test 6 passed!")


def alert_cooldown_test():

    reset_detector()

    print("\nTest 7: Alert Cooldown Test")

    output = StringIO()

    with redirect_stdout(output):

        for i in range(100):

            simulate_scan(
                source_ip="192.168.1.100",
                destination_ip="192.168.1.200",
                destination_port=443 + i,
                flags="S",
                timestamp=1000.0 + i * 0.1
            )

    alert_count = output.getvalue().count("Potential port scan detected")

    assert alert_count == 1, "Alert cooldown should prevent multiple alerts."

    print("Test 7 passed!")


def expired_connection_cleanup_test():

    reset_detector()

    print("\nTest 8: Expired Cooldown Test")

    output = StringIO()

    with redirect_stdout(output):

        for timestamp in [1000.0, 1065.0]:

            for port in range(20, 30):

                simulate_scan(
                    source_ip="192.168.1.100",
                    destination_ip="192.168.1.200",
                    destination_port=port,
                    flags="S",
                    timestamp=timestamp
                )

    alert_count = output.getvalue().count("Potential port scan detected")

    assert alert_count == 2, "A new alert should be generated after the cooldown expires."

    print("Test 8 passed!")


if __name__ == "__main__":

    test_normal_port_scan()
    test_below_threshold()
    test_repeated_port_scan_detection()
    test_slow_port_scan_detection()
    syn_ack_test()
    multiple_source_ips_test()
    alert_cooldown_test()
    expired_connection_cleanup_test()

    print("\nAll 8 tests passed!")