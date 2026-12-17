from scapy.all import ARP, IP, TCP
from contextlib import redirect_stdout
from io import StringIO
from detectors.arp_spoofing import (
    detect_arp_spoofing,
    arp_table,
    arp_spoofing_alerts
)


def simulate_packet(source_ip, source_mac, destination_ip, op, timestamp):

    packet = ARP(
        psrc=source_ip,
        hwsrc=source_mac,
        pdst=destination_ip,
        hwdst="aa:bb:cc:dd:ee:02",
        op=op
    )

    packet.time = timestamp

    detect_arp_spoofing(packet)


def reset_detector():
    arp_table.clear()
    arp_spoofing_alerts.clear()


def test_new_mapping():

    reset_detector()

    print("\nTest 1: Learn New Mapping")

    output = StringIO()

    with redirect_stdout(output):

        simulate_packet(
            source_ip="192.168.1.1",
            source_mac="aa:bb:cc:dd:ee:01",
            destination_ip="192.168.1.100",
            op=2,
            timestamp=1000.0
        )

    alert_count = output.getvalue().count(
        "ARP spoofing detected"
    )

    assert alert_count == 0

    assert arp_table["192.168.1.1"] == "aa:bb:cc:dd:ee:01"

    assert len(arp_table) == 1

    print("Test 1 passed!")


def test_matching_mac():

    reset_detector()

    print("\nTest 2: Matching MAC Address")

    output = StringIO()

    with redirect_stdout(output):

        for i in range(2):

            simulate_packet(
                source_ip="192.168.1.1",
                source_mac="aa:bb:cc:dd:ee:01",
                destination_ip="192.168.1.100",
                op=2,
                timestamp=1000.0 + i
            )

    alert_count = output.getvalue().count(
        "ARP spoofing detected"
    )

    assert alert_count == 0

    assert len(arp_table) == 1

    assert arp_table["192.168.1.1"] == "aa:bb:cc:dd:ee:01"

    print("Test 2 passed!")


def test_conflicting_mac():

    reset_detector()

    print("\nTest 3: Conflicting MAC Address")

    output = StringIO()

    with redirect_stdout(output):

        simulate_packet(
            source_ip="192.168.1.1",
            source_mac="aa:bb:cc:dd:ee:01",
            destination_ip="192.168.1.100",
            op=2,
            timestamp=1000.0
        )

        simulate_packet(
            source_ip="192.168.1.1",
            source_mac="aa:bb:cc:dd:ee:99",
            destination_ip="192.168.1.100",
            op=2,
            timestamp=1005.0
        )

    alert_count = output.getvalue().count(
        "ARP spoofing detected"
    )

    assert alert_count == 1

    assert arp_spoofing_alerts["192.168.1.1"] == 1005.0

    print("Test 3 passed!")


def test_no_arp_request():

    reset_detector()

    print("\nTest 4: Ignore ARP Requests")

    output = StringIO()

    with redirect_stdout(output):

        for i in range(2):

            simulate_packet(
                source_ip="192.168.1.1",
                source_mac="aa:bb:cc:dd:ee:01",
                destination_ip="192.168.1.100",
                op=1,
                timestamp=1000.0 + i
            )

    alert_count = output.getvalue().count(
        "ARP spoofing detected"
    )

    assert alert_count == 0

    assert len(arp_table) == 0

    assert len(arp_spoofing_alerts) == 0

    print("Test 4 passed!")


def test_non_arp_packet():

    reset_detector()

    print("\nTest 5: Non-ARP Packet Testing")

    output = StringIO()

    with redirect_stdout(output):

        for i in range(2):

            packet = IP(
                src="192.168.1.100",
                dst="192.168.1.200"
            ) / TCP(dport=443)

            packet.time = 1000.0 + i

            detect_arp_spoofing(packet)

    alert_count = output.getvalue().count(
        "ARP spoofing detected"
    )

    assert alert_count == 0

    assert len(arp_table) == 0

    assert len(arp_spoofing_alerts) == 0

    print("Test 5 passed!")


def test_arp_pairs():

    reset_detector()

    print("\nTest 6: Multiple Pairs")

    output = StringIO()

    source_ips = [
        "192.168.1.100",
        "192.168.1.101",
        "192.168.1.102"
    ]

    source_macs = [
        "aa:bb:cc:dd:ee:00",
        "aa:bb:cc:dd:ee:01",
        "aa:bb:cc:dd:ee:02"
    ]

    with redirect_stdout(output):

        for i in range(2):

            for source_ip, source_mac in zip(source_ips, source_macs):

                simulate_packet(
                    source_ip=source_ip,
                    source_mac=source_mac,
                    destination_ip="192.168.1.200",
                    op=2,
                    timestamp=1000.0 + i
                )

    alert_count = output.getvalue().count(
        "ARP spoofing detected"
    )

    assert alert_count == 0

    assert len(arp_table) == 3

    assert arp_table == dict(zip(source_ips, source_macs))

    print("Test 6 passed!")


def alert_cooldown_test():

    reset_detector()

    print("\nTest 7: Alert Cooldown")

    output = StringIO()

    with redirect_stdout(output):

        # Establish the original IP-to-MAC mapping
        simulate_packet(
            source_ip="192.168.1.1",
            source_mac="aa:bb:cc:dd:ee:01",
            destination_ip="192.168.1.100",
            op=2,
            timestamp=1000.0
        )

        # Simulate 100 conflicting ARP replies
        for i in range(100):

            simulate_packet(
                source_ip="192.168.1.1",
                source_mac="aa:bb:cc:dd:ee:99",
                destination_ip="192.168.1.100",
                op=2,
                timestamp=1005.0 + i * 0.05
            )

    alert_count = output.getvalue().count(
        "ARP spoofing detected"
    )

    assert alert_count == 1, "Only one alert should be generated"

    assert arp_spoofing_alerts["192.168.1.1"] == 1005.0

    print("Test 7 passed!")


def expired_cooldown_test():

    reset_detector()

    print("\nTest 8: Expired Cooldown")

    output = StringIO()

    with redirect_stdout(output):

        # Establish the original IP-to-MAC mapping
        simulate_packet(
            source_ip="192.168.1.1",
            source_mac="aa:bb:cc:dd:ee:01",
            destination_ip="192.168.1.100",
            op=2,
            timestamp=1000.0
        )

        # Generate first alert
        simulate_packet(
            source_ip="192.168.1.1",
            source_mac="aa:bb:cc:dd:ee:99",
            destination_ip="192.168.1.100",
            op=2,
            timestamp=1020.0
        )

        # Conflict during cooldown
        simulate_packet(
            source_ip="192.168.1.1",
            source_mac="aa:bb:cc:dd:ee:99",
            destination_ip="192.168.1.100",
            op=2,
            timestamp=1070.0
        )

        # Conflict after cooldown expires
        simulate_packet(
            source_ip="192.168.1.1",
            source_mac="aa:bb:cc:dd:ee:99",
            destination_ip="192.168.1.100",
            op=2,
            timestamp=1085.0
        )

    alert_count = output.getvalue().count(
        "ARP spoofing detected"
    )

    assert alert_count == 2

    assert len(arp_table) == 1

    assert arp_spoofing_alerts["192.168.1.1"] == 1085.0

    print("Test 8 passed!")


def test_original_mapping():

    reset_detector()

    print("\nTest 9: Preserve Original Mapping")

    output = StringIO()

    with redirect_stdout(output):

        # Establish the original IP-to-MAC mapping
        simulate_packet(
            source_ip="192.168.1.1",
            source_mac="aa:bb:cc:dd:ee:01",
            destination_ip="192.168.1.100",
            op=2,
            timestamp=1000.0
        )

        # Simulate a conflicting MAC address
        simulate_packet(
            source_ip="192.168.1.1",
            source_mac="aa:bb:cc:dd:ee:99",
            destination_ip="192.168.1.100",
            op=2,
            timestamp=1020.0
        )

    alert_count = output.getvalue().count(
        "ARP spoofing detected"
    )

    assert alert_count == 1

    assert arp_table["192.168.1.1"] == "aa:bb:cc:dd:ee:01"

    assert len(arp_table) == 1

    print("Test 9 passed!")


if __name__ == "__main__":

    test_new_mapping()
    test_matching_mac()
    test_conflicting_mac()
    test_no_arp_request()
    test_non_arp_packet()
    test_arp_pairs()
    alert_cooldown_test()
    expired_cooldown_test()
    test_original_mapping()

    print("\nAll 9 ARP spoofing tests passed!")