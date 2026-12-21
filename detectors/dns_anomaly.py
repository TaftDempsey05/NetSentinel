from scapy.all import IP, DNS, DNSQR
from datetime import datetime

dns_connections = {}

dns_query_threshold = 50
dns_query_time_window = 10

dns_domain_length_threshold = 100
dns_label_length_threshold = 50

dns_alerts = {}
dns_alert_cooldown = 60


def detect_dns_anomaly(packet):

    if not packet.haslayer(IP) or not packet.haslayer(DNS) or not packet.haslayer(DNSQR):
        return

    source_ip = packet[IP].src
    destination_ip = packet[IP].dst
    dns_qr = packet[DNS].qr
    timestamp = float(packet.time)

    cleanup_dns_connections(timestamp)

    # Ignore DNS responses
    if dns_qr != 0:
        return

    # Decode the domain name
    domain_name = packet[DNSQR].qname.decode(
        "utf-8", errors="replace"
    ).rstrip(".")

    # Detect excessive domain length
    if len(domain_name) > dns_domain_length_threshold:

        alert_key = (source_ip, "domain_length")

        last_alert_time = dns_alerts.get(
            alert_key, float("-inf")
        )

        if timestamp - last_alert_time >= dns_alert_cooldown:

            print(f"{domain_name} is suspicious because the the domain name is longer than 100.")

            dns_alerts[alert_key] = timestamp

    # Detect excessive label length
    labels = domain_name.split(".")

    for label in labels:

        if len(label) > dns_label_length_threshold:

            alert_key = (source_ip, "label_length")

            last_alert_time = dns_alerts.get(
                alert_key, float("-inf")
            )

            if timestamp - last_alert_time >= dns_alert_cooldown:

                print(f"The label {label} in the name is longer than 50 and is marked suspicious.")

                dns_alerts[alert_key] = timestamp

            break

    # Track DNS queries by source IP
    if source_ip not in dns_connections:
        dns_connections[source_ip] = []

    dns_connections[source_ip].append(
        (domain_name, timestamp)
    )

    # Detect excessive DNS query frequency
    if len(dns_connections[source_ip]) >= dns_query_threshold:

        alert_key = (source_ip, "query_frequency")

        last_alert_time = dns_alerts.get(
            alert_key, float("-inf")
        )

        if timestamp - last_alert_time >= dns_alert_cooldown:

            print(f"{source_ip} is marked as suspicious because it is generating a lot of requests.")

            dns_alerts[alert_key] = timestamp


def cleanup_dns_connections(timestamp):

    # Remove DNS queries outside the time window
    for source_ip in list(dns_connections):

        dns_connections[source_ip] = [
            t for t in dns_connections[source_ip]
            if timestamp - t[1] <= dns_query_time_window
        ]

        # Remove empty connection entries
        if not dns_connections[source_ip]:
            del dns_connections[source_ip]

    # Remove expired alert cooldowns
    for alert_key in list(dns_alerts):

        if timestamp - dns_alerts[alert_key] >= dns_alert_cooldown:
            del dns_alerts[alert_key]