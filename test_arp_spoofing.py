
from scapy.all import ARP, IP, TCP
from contextlib import redirect_stdout
from io import StringIO
from engine.alerts import get_alerts, clear_alerts
from detectors.arp_spoofing import (
    detect_arp_spoofing,
    arp_table,
    arp_spoofing_alerts
)

SOURCE = "192.168.1.1"
DESTINATION = "192.168.1.100"

ORIGINAL = "aa:bb:cc:dd:ee:01"
CONFLICT = "aa:bb:cc:dd:ee:99"


def simulate_packet(source_ip, source_mac, destination_ip, op, timestamp):

    packet = ARP(
        psrc=source_ip,
        hwsrc=source_mac,
        pdst=destination_ip,
        hwdst="aa:bb:cc:dd:ee:02",
        op=op
    )

    packet.time = timestamp

    with redirect_stdout(StringIO()):
        detect_arp_spoofing(packet)


def reset_detector():

    arp_table.clear()
    arp_spoofing_alerts.clear()
    clear_alerts()


def learn_mapping():

    simulate_packet(SOURCE, ORIGINAL, DESTINATION, 2, 1000.0)


def test_new_mapping():

    reset_detector()

    learn_mapping()

    assert len(get_alerts()) == 0
    assert arp_table == {SOURCE: ORIGINAL}

    print("Test 1 passed: Learn new mapping")


def test_matching_mac():

    reset_detector()

    learn_mapping()

    simulate_packet(SOURCE, ORIGINAL, DESTINATION, 2, 1001.0)

    assert len(get_alerts()) == 0
    assert arp_table == {SOURCE: ORIGINAL}

    print("Test 2 passed: Matching MAC address")


def test_conflicting_mac():

    reset_detector()

    learn_mapping()

    simulate_packet(SOURCE, CONFLICT, DESTINATION, 2, 1005.0)

    alerts = get_alerts()

    assert len(alerts) == 1
    assert alerts[0]["alert_type"] == "ARP Spoofing"
    assert alerts[0]["severity"] == "High"
    assert alerts[0]["source_ip"] == SOURCE
    assert alerts[0]["destination_ip"] == DESTINATION

    assert arp_spoofing_alerts[SOURCE] == 1005.0

    print("Test 3 passed: Conflicting MAC address")


def test_no_arp_request():

    reset_detector()

    for i in range(2):
        simulate_packet(
            SOURCE, ORIGINAL, DESTINATION, 1, 1000.0 + i
        )

    assert len(get_alerts()) == 0
    assert len(arp_table) == 0
    assert len(arp_spoofing_alerts) == 0

    print("Test 4 passed: Ignore ARP requests")


def test_non_arp_packet():

    reset_detector()

    for i in range(2):

        packet = IP(
            src="192.168.1.10",
            dst=DESTINATION
        ) / TCP(dport=443)

        packet.time = 1000.0 + i

        with redirect_stdout(StringIO()):
            detect_arp_spoofing(packet)

    assert len(get_alerts()) == 0
    assert len(arp_table) == 0
    assert len(arp_spoofing_alerts) == 0

    print("Test 5 passed: Non-ARP packets")


def test_arp_pairs():

    reset_detector()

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

    for i in range(2):
        for ip, mac in zip(source_ips, source_macs):

            simulate_packet(
                ip, mac, "192.168.1.200", 2, 1000.0 + i
            )

    assert len(get_alerts()) == 0
    assert len(arp_table) == 3

    assert arp_table == dict(zip(source_ips, source_macs))

    print("Test 6 passed: Multiple IP-to-MAC pairs")


def test_alert_cooldown():

    reset_detector()

    learn_mapping()

    for i in range(100):
        simulate_packet(
            SOURCE, CONFLICT, DESTINATION, 2, 1005.0 + i * 0.05
        )

    assert len(get_alerts()) == 1

    assert arp_spoofing_alerts[SOURCE] == 1005.0, (
        "Cooldown timestamp should only update when an alert is generated. "
        f"Expected 1005.0, got {arp_spoofing_alerts[SOURCE]}"
    )

    print("Test 7 passed: Alert cooldown")


def test_expired_cooldown():

    reset_detector()

    learn_mapping()

    for timestamp in [1020.0, 1070.0, 1085.0]:

        simulate_packet(
            SOURCE, CONFLICT, DESTINATION, 2, timestamp
        )

    assert len(get_alerts()) == 2
    assert len(arp_table) == 1
    assert arp_spoofing_alerts[SOURCE] == 1085.0

    print("Test 8 passed: Expired cooldown")


def test_original_mapping():

    reset_detector()

    learn_mapping()

    simulate_packet(SOURCE, CONFLICT, DESTINATION, 2, 1020.0)

    assert len(get_alerts()) == 1
    assert arp_table == {SOURCE: ORIGINAL}

    print("Test 9 passed: Preserve original mapping")


if __name__ == "__main__":

    test_new_mapping()
    test_matching_mac()
    test_conflicting_mac()
    test_no_arp_request()
    test_non_arp_packet()
    test_arp_pairs()
    test_alert_cooldown()
    test_expired_cooldown()
    test_original_mapping()

    print("\nAll 9 ARP spoofing tests passed!")
