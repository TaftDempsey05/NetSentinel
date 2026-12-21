
from scapy.all import IP, UDP, TCP, DNS, DNSQR
from contextlib import redirect_stdout
from io import StringIO
from engine.alerts import get_alerts, clear_alerts
from detectors.dns_anomaly import (
    detect_dns_anomaly,
    cleanup_dns_connections,
    dns_connections,
    dns_alerts
)

SOURCE = "192.168.1.10"
DESTINATION = "192.168.1.1"

NORMAL = "www.example.com"

LONG_DOMAIN = "a" * 48 + "." + "b" * 48 + ".example.com"

LONG_LABEL = "a" * 55 + ".example.com"

BOTH = "a" * 55 + "." + "b" * 48 + ".example.com"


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

    with redirect_stdout(StringIO()):
        detect_dns_anomaly(packet)


def reset_detector():

    dns_connections.clear()
    dns_alerts.clear()
    clear_alerts()


def count_alerts(alert_type):

    return sum(
        alert["alert_type"] == alert_type
        for alert in get_alerts()
    )


def test_normal_dns_query():

    reset_detector()

    simulate_packet(
        SOURCE, DESTINATION, NORMAL, 0, 1000.0
    )

    assert len(get_alerts()) == 0
    assert len(dns_connections) == 1
    assert len(dns_connections[SOURCE]) == 1
    assert len(dns_alerts) == 0

    print("Test 1 passed: Normal DNS query")


def test_excessive_domain_length():

    reset_detector()

    simulate_packet(
        SOURCE, DESTINATION, LONG_DOMAIN, 0, 1000.0
    )

    alerts = get_alerts()

    assert len(alerts) == 1
    assert alerts[0]["alert_type"] == "DNS Domain Length"
    assert alerts[0]["severity"] == "Medium"
    assert alerts[0]["source_ip"] == SOURCE
    assert alerts[0]["destination_ip"] == DESTINATION

    assert (SOURCE, "domain_length") in dns_alerts
    assert (SOURCE, "label_length") not in dns_alerts

    print("Test 2 passed: Excessive domain length")


def test_excessive_label_length():

    reset_detector()

    simulate_packet(
        SOURCE, DESTINATION, LONG_LABEL, 0, 1000.0
    )

    assert len(get_alerts()) == 1
    assert count_alerts("DNS Label Length") == 1

    assert (SOURCE, "label_length") in dns_alerts
    assert (SOURCE, "domain_length") not in dns_alerts

    print("Test 3 passed: Excessive label length")


def test_both_length_thresholds():

    reset_detector()

    simulate_packet(
        SOURCE, DESTINATION, BOTH, 0, 1000.0
    )

    assert len(get_alerts()) == 2

    assert count_alerts("DNS Domain Length") == 1
    assert count_alerts("DNS Label Length") == 1
    assert count_alerts("DNS Query Frequency") == 0

    assert len(dns_alerts) == 2
    assert len(dns_connections[SOURCE]) == 1

    print("Test 4 passed: Both length thresholds")


def test_ignore_dns_responses():

    reset_detector()

    for i in range(50):
        simulate_packet(
            SOURCE, DESTINATION, BOTH, 1, 1000.0 + i * 0.1
        )

    assert len(get_alerts()) == 0
    assert len(dns_connections) == 0
    assert len(dns_alerts) == 0

    print("Test 5 passed: Ignore DNS responses")


def test_non_dns_packets():

    reset_detector()

    for i in range(50):

        packet = IP(
            src=SOURCE,
            dst=DESTINATION
        ) / TCP(dport=443)

        packet.time = 1000.0 + i * 0.1

        with redirect_stdout(StringIO()):
            detect_dns_anomaly(packet)

    assert len(get_alerts()) == 0
    assert len(dns_connections) == 0
    assert len(dns_alerts) == 0

    print("Test 6 passed: Non-DNS packets")


def test_query_frequency():

    reset_detector()

    for i in range(50):
        simulate_packet(
            SOURCE, DESTINATION, NORMAL, 0, 1000.0 + i * 0.1
        )

    assert len(get_alerts()) == 1
    assert count_alerts("DNS Query Frequency") == 1

    assert len(dns_connections[SOURCE]) == 50
    assert len(dns_alerts) == 1

    assert (SOURCE, "query_frequency") in dns_alerts

    print("Test 7 passed: Query frequency threshold")


def test_below_frequency_threshold():

    reset_detector()

    for i in range(49):
        simulate_packet(
            SOURCE, DESTINATION, NORMAL, 0, 1000.0 + i * 0.1
        )

    assert len(get_alerts()) == 0
    assert len(dns_connections[SOURCE]) == 49
    assert len(dns_alerts) == 0

    print("Test 8 passed: Below frequency threshold")


def test_slow_dns_traffic():

    reset_detector()

    for i in range(50):
        simulate_packet(
            SOURCE, DESTINATION, NORMAL, 0, 1000.0 + i * 1.25
        )

    assert len(get_alerts()) == 0
    assert len(dns_connections[SOURCE]) == 9
    assert len(dns_alerts) == 0

    print("Test 9 passed: Slow DNS traffic")


def test_multiple_source_ips():

    reset_detector()

    sources = [SOURCE, "192.168.1.20"]

    for i in range(25):
        for source in sources:
            simulate_packet(
                source, DESTINATION, NORMAL, 0, 1000.0 + i * 0.1
            )

    assert len(get_alerts()) == 0
    assert len(dns_connections) == 2
    assert len(dns_alerts) == 0

    for source in sources:
        assert len(dns_connections[source]) == 25

    print("Test 10 passed: Multiple source IPs")


def test_alert_cooldown():

    reset_detector()

    for i in range(100):
        simulate_packet(
            SOURCE, DESTINATION, NORMAL, 0, 1000.0 + i * 0.05
        )

    assert len(get_alerts()) == 1
    assert count_alerts("DNS Query Frequency") == 1

    assert len(dns_connections[SOURCE]) == 100
    assert len(dns_alerts) == 1

    assert dns_alerts[
        (SOURCE, "query_frequency")
    ] == 1000.0 + 49 * 0.05

    print("Test 11 passed: Alert cooldown")


def test_expired_cooldown():

    reset_detector()

    for start_time in [1000.0, 1065.0]:
        for i in range(50):
            simulate_packet(
                SOURCE, DESTINATION, NORMAL, 0, start_time + i * 0.1
            )

    assert len(get_alerts()) == 2
    assert count_alerts("DNS Query Frequency") == 2

    assert len(dns_connections[SOURCE]) == 50
    assert len(dns_alerts) == 1

    assert dns_alerts[
        (SOURCE, "query_frequency")
    ] == 1065.0 + 49 * 0.1

    print("Test 12 passed: Expired cooldown")


def test_inactive_connections():

    reset_detector()

    for i in range(10):
        simulate_packet(
            SOURCE, DESTINATION, NORMAL, 0, 1000.0 + i * 0.05
        )

    assert len(get_alerts()) == 0
    assert len(dns_connections[SOURCE]) == 10

    dns_alerts[(SOURCE, "query_frequency")] = 1000.0

    cleanup_dns_connections(1020.0)

    assert len(dns_connections) == 0
    assert len(dns_alerts) == 1

    cleanup_dns_connections(1070.0)

    assert len(dns_alerts) == 0
    assert len(get_alerts()) == 0

    print("Test 13 passed: Inactive connection cleanup")


def test_independent_cooldowns():

    reset_detector()

    for i in range(50):
        simulate_packet(
            SOURCE, DESTINATION, BOTH, 0, 1000.0 + i * 0.1
        )

    assert len(get_alerts()) == 3

    assert count_alerts("DNS Domain Length") == 1
    assert count_alerts("DNS Label Length") == 1
    assert count_alerts("DNS Query Frequency") == 1

    assert len(dns_alerts) == 3
    assert len(dns_connections[SOURCE]) == 50

    assert (SOURCE, "domain_length") in dns_alerts
    assert (SOURCE, "label_length") in dns_alerts
    assert (SOURCE, "query_frequency") in dns_alerts

    print("Test 14 passed: Independent cooldowns")


def test_multiple_suspicious_labels():

    reset_detector()

    domain_name = "a" * 55 + "." + "b" * 55 + ".example.com"

    simulate_packet(
        SOURCE, DESTINATION, domain_name, 0, 1000.0
    )

    assert len(get_alerts()) == 2

    assert count_alerts("DNS Domain Length") == 1
    assert count_alerts("DNS Label Length") == 1
    assert count_alerts("DNS Query Frequency") == 0

    assert len(dns_alerts) == 2
    assert len(dns_connections[SOURCE]) == 1

    print("Test 15 passed: Multiple suspicious labels")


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
