
from scapy.all import IP, TCP
from engine.alerts import generate_alert

syn_connections = {}

syn_flood_threshold = 100

syn_flood_time_window = 10  # Seconds

syn_flood_alerts = {}

syn_flood_alert_cooldown = 60  # Seconds


def detect_syn_flood(packet):

    if not packet.haslayer(IP) or not packet.haslayer(TCP):
        return

    source_ip = packet[IP].src
    destination_ip = packet[IP].dst
    tcp_flags = packet[TCP].flags
    timestamp = float(packet.time)

    cleanup_syn_connections(timestamp)

    if (tcp_flags & 0x02) and not (tcp_flags & 0x10):

        if destination_ip not in syn_connections:

            syn_connections[destination_ip] = []

        syn_connections[destination_ip].append(
            (source_ip, timestamp)
        )

        if len(syn_connections[destination_ip]) >= syn_flood_threshold:

            last_alert_time = syn_flood_alerts.get(
                destination_ip, float("-inf")
            )

            if timestamp - last_alert_time >= syn_flood_alert_cooldown:

                unique_sources = {
                    src for src, _ in syn_connections[destination_ip]
                }

                source_ips = ", ".join(sorted(unique_sources))

                generate_alert(
                    alert_type="SYN Flood",
                    severity="High",
                    source_ip=source_ips,
                    destination_ip=destination_ip,
                    description=(
                        f"Potential SYN flood detected. "
                        f"Number of SYN packets: "
                        f"{len(syn_connections[destination_ip])}. "
                        f"Time window: {syn_flood_time_window} seconds. "
                        f"Number of unique sources: {len(unique_sources)}."
                    ),
                    timestamp=timestamp
                )

                syn_flood_alerts[destination_ip] = timestamp


def cleanup_syn_connections(timestamp):

    for destination_ip in list(syn_connections):

        syn_connections[destination_ip] = [
            t for t in syn_connections[destination_ip]
            if timestamp - t[1] <= syn_flood_time_window
        ]

        if not syn_connections[destination_ip]:

            del syn_connections[destination_ip]

    for destination_ip in list(syn_flood_alerts):

        if timestamp - syn_flood_alerts[destination_ip] >= syn_flood_alert_cooldown:

            del syn_flood_alerts[destination_ip]
