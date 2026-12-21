
from scapy.all import IP, DNS, DNSQR
from engine.alerts import generate_alert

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

    if dns_qr != 0:
        return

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

            generate_alert(
                alert_type="DNS Domain Length",
                severity="Medium",
                source_ip=source_ip,
                destination_ip=destination_ip,
                description=(
                    f"{domain_name} is suspicious because "
                    f"the domain name is longer than "
                    f"{dns_domain_length_threshold} characters. "
                    f"Domain length: {len(domain_name)}."
                ),
                timestamp=timestamp
            )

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

                generate_alert(
                    alert_type="DNS Label Length",
                    severity="Medium",
                    source_ip=source_ip,
                    destination_ip=destination_ip,
                    description=(
                        f"The label {label} in the name "
                        f"is longer than "
                        f"{dns_label_length_threshold} characters "
                        f"and is marked suspicious. "
                        f"Label length: {len(label)}. "
                        f"Domain: {domain_name}."
                    ),
                    timestamp=timestamp
                )

                dns_alerts[alert_key] = timestamp

            break

    # Track DNS queries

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

            generate_alert(
                alert_type="DNS Query Frequency",
                severity="Medium",
                source_ip=source_ip,
                destination_ip=destination_ip,
                description=(
                    f"{source_ip} is marked as suspicious "
                    f"because it is generating a lot of requests. "
                    f"Number of queries: "
                    f"{len(dns_connections[source_ip])}. "
                    f"Time window: {dns_query_time_window} seconds."
                ),
                timestamp=timestamp
            )

            dns_alerts[alert_key] = timestamp


def cleanup_dns_connections(timestamp):

    for source_ip in list(dns_connections):

        dns_connections[source_ip] = [
            t for t in dns_connections[source_ip]
            if timestamp - t[1] <= dns_query_time_window
        ]

        if not dns_connections[source_ip]:

            del dns_connections[source_ip]

    for alert_key in list(dns_alerts):

        if timestamp - dns_alerts[alert_key] >= dns_alert_cooldown:

            del dns_alerts[alert_key]
