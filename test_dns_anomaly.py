
from scapy.all import IP, UDP, TCP, DNS, DNSQR
from contextlib import redirect_stdout
from io import StringIO
from detectors.dns_anomaly import (
    detect_dns_anomaly,
    cleanup_dns_connections,
    dns_connections,
    dns_alerts
)


def simulate_packet(source_ip, destination_ip, domain_name, dns_qr, timestamp):

    packet = IP(
        src=source_ip,
        dst=destination_ip
    ) / UDP(
        sport=12345,
        dport=53
    ) / DNS(
        qr=dns_qr,
        qd=DNSQR(qname=domain_name)
    )

    packet.time = timestamp

    detect_dns_anomaly(packet)


def reset_detector():
    dns_connections.clear()
    dns_alerts.clear()


def test_normal_dns_query():

    reset_detector()

    print("\nTest 1: Normal DNS Query")

    output = StringIO()

    with redirect_stdout(output):

        simulate_packet(
            source_ip="192.168.1.10",
            destination_ip="192.168.1.1",
            domain_name="www.example.com",
            dns_qr=0,
            timestamp=1000.0
        )

    assert output.getvalue() == ""

    assert len(dns_connections) == 1

    assert len(dns_connections["192.168.1.10"]) == 1

    assert len(dns_alerts) == 0

    print("Test 1 passed!")


def test_excessive_domain_length():

    reset_detector()

    print("\nTest 2: Excessive Domain Length")

    output = StringIO()

    domain_name = "a" * 48 + "." + "b" * 48 + ".example.com"

    with redirect_stdout(output):

        simulate_packet(
            source_ip="192.168.1.10",
            destination_ip="192.168.1.1",
            domain_name=domain_name,
            dns_qr=0,
            timestamp=1000.0
        )

    alert_count = output.getvalue().count(
        "the domain name is longer than 100"
    )

    assert alert_count == 1

    assert len(dns_alerts) == 1

    assert ("192.168.1.10", "domain_length") in dns_alerts

    assert ("192.168.1.10", "label_length") not in dns_alerts

    print("Test 2 passed!")


def test_excessive_label_length():

    reset_detector()

    print("\nTest 3: Excessive Label Length")

    output = StringIO()

    domain_name = "a" * 55 + ".example.com"

    with redirect_stdout(output):

        simulate_packet(
            source_ip="192.168.1.10",
            destination_ip="192.168.1.1",
            domain_name=domain_name,
            dns_qr=0,
            timestamp=1000.0
        )

    alert_count = output.getvalue().count(
        "in the name is longer than 50"
    )

    assert alert_count == 1

    assert len(dns_alerts) == 1

    assert ("192.168.1.10", "label_length") in dns_alerts

    assert ("192.168.1.10", "domain_length") not in dns_alerts

    print("Test 3 passed!")


def test_both_length_thresholds():

    reset_detector()

    print("\nTest 4: Both Length Thresholds Exceeded")

    output = StringIO()

    domain_name = "a" * 55 + "." + "b" * 48 + ".example.com"

    with redirect_stdout(output):

        simulate_packet(
            source_ip="192.168.1.10",
            destination_ip="192.168.1.1",
            domain_name=domain_name,
            dns_qr=0,
            timestamp=1000.0
        )

    domain_alert_count = output.getvalue().count(
        "the domain name is longer than 100"
    )

    label_alert_count = output.getvalue().count(
        "in the name is longer than 50"
    )

    assert domain_alert_count == 1

    assert label_alert_count == 1

    assert len(dns_alerts) == 2

    assert len(dns_connections["192.168.1.10"]) == 1

    assert ("192.168.1.10", "label_length") in dns_alerts

    assert ("192.168.1.10", "domain_length") in dns_alerts

    assert ("192.168.1.10", "query_frequency") not in dns_alerts

    print("Test 4 passed!")


def test_ignore_dns_responses():

    reset_detector()

    print("\nTest 5: Ignoring DNS Responses")

    output = StringIO()

    domain_name = "a" * 55 + "." + "b" * 48 + ".example.com"

    with redirect_stdout(output):

        for i in range(50):

            simulate_packet(
                source_ip="192.168.1.10",
                destination_ip="192.168.1.1",
                domain_name=domain_name,
                dns_qr=1,
                timestamp=1000.0 + i * 0.1
            )

    assert output.getvalue() == ""

    assert len(dns_connections) == 0

    assert len(dns_alerts) == 0

    print("Test 5 passed!")


def test_non_dns_packets():

    reset_detector()

    print("\nTest 6: Non-DNS Packets")

    output = StringIO()

    with redirect_stdout(output):

        for i in range(50):

            packet = IP(
                src="192.168.1.10",
                dst="192.168.1.1"
            ) / TCP(dport=443)

            packet.time = 1000.0 + i * 0.1

            detect_dns_anomaly(packet)

    assert output.getvalue() == ""

    assert len(dns_connections) == 0

    assert len(dns_alerts) == 0

    print("Test 6 passed!")


def test_query_frequency():

    reset_detector()

    print("\nTest 7: Query Frequency Threshold")

    output = StringIO()

    domain_name = "www.example.com"

    with redirect_stdout(output):

        for i in range(50):

            simulate_packet(
                source_ip="192.168.1.10",
                destination_ip="192.168.1.1",
                domain_name=domain_name,
                dns_qr=0,
                timestamp=1000.0 + i * 0.1
            )

    alert_count = output.getvalue().count(
        "it is generating a lot of requests"
    )

    assert alert_count == 1

    assert len(dns_connections["192.168.1.10"]) == 50

    assert len(dns_alerts) == 1

    assert ("192.168.1.10", "query_frequency") in dns_alerts

    print("Test 7 passed!")


def test_below_frequency_threshold():

    reset_detector()

    print("\nTest 8: Below Frequency Threshold")

    output = StringIO()

    domain_name = "www.example.com"

    with redirect_stdout(output):

        for i in range(49):

            simulate_packet(
                source_ip="192.168.1.10",
                destination_ip="192.168.1.1",
                domain_name=domain_name,
                dns_qr=0,
                timestamp=1000.0 + i * 0.1
            )

    assert output.getvalue() == ""

    assert len(dns_connections["192.168.1.10"]) == 49

    assert len(dns_alerts) == 0

    assert ("192.168.1.10", "query_frequency") not in dns_alerts

    print("Test 8 passed!")


def test_slow_dns_traffic():

    reset_detector()

    print("\nTest 9: Slow DNS Traffic")

    output = StringIO()

    domain_name = "www.example.com"

    with redirect_stdout(output):

        for i in range(50):

            simulate_packet(
                source_ip="192.168.1.10",
                destination_ip="192.168.1.1",
                domain_name=domain_name,
                dns_qr=0,
                timestamp=1000.0 + i * 1.25
            )

    assert output.getvalue() == ""

    assert len(dns_connections["192.168.1.10"]) == 9

    assert len(dns_alerts) == 0

    print("Test 9 passed!")


def test_multiple_source_ips():

    reset_detector()

    print("\nTest 10: Multiple Source IPs")

    output = StringIO()

    domain_name = "www.example.com"

    source_ips = [
        "192.168.1.10",
        "192.168.1.20"
    ]

    with redirect_stdout(output):

        for i in range(25):

            for source in source_ips:

                simulate_packet(
                    source_ip=source,
                    destination_ip="192.168.1.1",
                    domain_name=domain_name,
                    dns_qr=0,
                    timestamp=1000.0 + i * 0.1
                )

    assert output.getvalue() == ""

    assert len(dns_connections) == 2

    assert len(dns_connections["192.168.1.10"]) == 25

    assert len(dns_connections["192.168.1.20"]) == 25

    assert len(dns_alerts) == 0

    print("Test 10 passed!")


def test_alert_cooldown():

    reset_detector()

    print("\nTest 11: Alert Cooldown")

    output = StringIO()

    domain_name = "www.example.com"

    with redirect_stdout(output):

        for i in range(100):

            simulate_packet(
                source_ip="192.168.1.10",
                destination_ip="192.168.1.1",
                domain_name=domain_name,
                dns_qr=0,
                timestamp=1000.0 + i * 0.05
            )

    alert_count = output.getvalue().count(
        "it is generating a lot of requests"
    )

    assert alert_count == 1

    assert len(dns_connections["192.168.1.10"]) == 100

    assert len(dns_alerts) == 1

    assert dns_alerts[
        ("192.168.1.10", "query_frequency")
    ] == 1002.45

    print("Test 11 passed!")


def test_expired_cooldown():

    reset_detector()

    print("\nTest 12: Expired Cooldown")

    output = StringIO()

    domain_name = "www.example.com"

    start_times = [1000.0, 1065.0]

    with redirect_stdout(output):

        for start_time in start_times:

            for i in range(50):

                simulate_packet(
                    source_ip="192.168.1.10",
                    destination_ip="192.168.1.1",
                    domain_name=domain_name,
                    dns_qr=0,
                    timestamp=start_time + i * 0.1
                )

    alert_count = output.getvalue().count(
        "it is generating a lot of requests"
    )

    assert alert_count == 2

    assert len(dns_connections["192.168.1.10"]) == 50

    assert len(dns_alerts) == 1

    assert dns_alerts[
        ("192.168.1.10", "query_frequency")
    ] == 1069.9

    print("Test 12 passed!")


def test_inactive_connections():

    reset_detector()

    print("\nTest 13: Inactive Connection Cleanup")

    output = StringIO()

    domain_name = "www.example.com"

    with redirect_stdout(output):

        for i in range(10):

            simulate_packet(
                source_ip="192.168.1.10",
                destination_ip="192.168.1.1",
                domain_name=domain_name,
                dns_qr=0,
                timestamp=1000.0 + i * 0.05
            )

    assert output.getvalue() == ""

    assert len(dns_connections["192.168.1.10"]) == 10

    assert len(dns_alerts) == 0

    # Manually create an alert record to test cleanup
    dns_alerts[
        ("192.168.1.10", "query_frequency")
    ] = 1000.0

    cleanup_dns_connections(1020.0)

    assert len(dns_connections) == 0

    assert len(dns_alerts) == 1

    cleanup_dns_connections(1070.0)

    assert len(dns_alerts) == 0

    print("Test 13 passed!")


def test_independent_cooldowns():

    reset_detector()

    print("\nTest 14: Independent Cooldowns")

    output = StringIO()

    domain_name = "a" * 55 + "." + "b" * 48 + ".example.com"

    with redirect_stdout(output):

        for i in range(50):

            simulate_packet(
                source_ip="192.168.1.10",
                destination_ip="192.168.1.1",
                domain_name=domain_name,
                dns_qr=0,
                timestamp=1000.0 + i * 0.1
            )

    domain_alert_count = output.getvalue().count(
        "the domain name is longer than 100"
    )

    label_alert_count = output.getvalue().count(
        "in the name is longer than 50"
    )

    frequency_alert_count = output.getvalue().count(
        "it is generating a lot of requests"
    )

    assert domain_alert_count == 1

    assert label_alert_count == 1

    assert frequency_alert_count == 1

    assert len(dns_alerts) == 3

    assert len(dns_connections["192.168.1.10"]) == 50

    assert ("192.168.1.10", "domain_length") in dns_alerts

    assert ("192.168.1.10", "label_length") in dns_alerts

    assert ("192.168.1.10", "query_frequency") in dns_alerts

    print("Test 14 passed!")


def test_multiple_suspicious_labels():

    reset_detector()

    print("\nTest 15: Multiple Suspicious Labels")

    output = StringIO()

    domain_name = "a" * 55 + "." + "b" * 55 + ".example.com"

    with redirect_stdout(output):

        simulate_packet(
            source_ip="192.168.1.10",
            destination_ip="192.168.1.1",
            domain_name=domain_name,
            dns_qr=0,
            timestamp=1000.0
        )

    domain_alert_count = output.getvalue().count(
        "the domain name is longer than 100"
    )

    label_alert_count = output.getvalue().count(
        "in the name is longer than 50"
    )

    frequency_alert_count = output.getvalue().count(
        "it is generating a lot of requests"
    )

    assert domain_alert_count == 1

    assert label_alert_count == 1

    assert frequency_alert_count == 0

    assert len(dns_alerts) == 2

    assert len(dns_connections["192.168.1.10"]) == 1

    assert ("192.168.1.10", "domain_length") in dns_alerts

    assert ("192.168.1.10", "label_length") in dns_alerts

    assert ("192.168.1.10", "query_frequency") not in dns_alerts

    print("Test 15 passed!")


if __name__ == "__main__":

    test_normal_dns_query()
    test_excessive_domain_length()
    test_excessive_label_length()
    test_both_length_thresholds()
    test_ignore_dns_responses()
    test_non_dns_packets()
    test_query_frequency()
    test_below_frequency_threshold()
    test_slow_dns_traffic()
    test_multiple_source_ips()
    test_alert_cooldown()
    test_expired_cooldown()
    test_inactive_connections()
    test_independent_cooldowns()
    test_multiple_suspicious_labels()

    print("\nAll 15 DNS anomaly tests passed!")
