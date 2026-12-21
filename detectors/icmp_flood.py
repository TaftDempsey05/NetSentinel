from scapy.all import IP, ICMP
from datetime import datetime
from engine.alerts import generate_alert

icmp_connections = {}

icmp_flood_threshold = 50
icmp_flood_time_window = 10  # Seconds

icmp_flood_alerts = {}
icmp_flood_alert_cooldown = 60  # Seconds


def detect_icmp_flood(packet):

    if not packet.haslayer(IP) or not packet.haslayer(ICMP):
        return

    source_ip = packet[IP].src
    destination_ip = packet[IP].dst
    icmp_type = packet[ICMP].type
    timestamp = float(packet.time)

    cleanup_icmp_connections(timestamp)

    # Only count ICMP Echo Requests
    if icmp_type == 8:

        if destination_ip not in icmp_connections:
            icmp_connections[destination_ip] = []

        icmp_connections[destination_ip].append(
            (source_ip, timestamp)
        )

        # Check packet threshold
        if len(icmp_connections[destination_ip]) >= icmp_flood_threshold:

            last_alert_time = icmp_flood_alerts.get(
                destination_ip, float("-inf")
            )

            # Check alert cooldown
            if timestamp - last_alert_time >= icmp_flood_alert_cooldown:

                unique_sources = {
                    src for src, _ in icmp_connections[destination_ip]
                }

                source_ips = ", ".join(sorted(unique_sources))

                generate_alert(
                    alert_type="ICMP Flood",
                    severity="High",
                    source_ip=source_ips,
                    destination_ip=destination_ip,
                    description=(
                        f"Potential ICMP Flood detected. "
                        f"Number of ICMP Echo Requests: "
                        f"{len(icmp_connections[destination_ip])}. "
                        f"Time Window: {icmp_flood_time_window} seconds. "
                        f"Number of unique sources: {len(unique_sources)}."
                    ),
                    timestamp=timestamp
                )

                icmp_flood_alerts[destination_ip] = timestamp


def cleanup_icmp_connections(timestamp):

    # Remove packets outside the time window
    for destination_ip in list(icmp_connections):

        icmp_connections[destination_ip] = [
            t for t in icmp_connections[destination_ip]
            if timestamp - t[1] <= icmp_flood_time_window
        ]

        # Remove empty dictionary entries
        if not icmp_connections[destination_ip]:
            del icmp_connections[destination_ip]

    # Remove expired alert cooldown entries
    for destination_ip in list(icmp_flood_alerts):

        if timestamp - icmp_flood_alerts[destination_ip] >= icmp_flood_alert_cooldown:
            del icmp_flood_alerts[destination_ip]