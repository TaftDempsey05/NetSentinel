from scapy.all import ARP
from datetime import datetime
from engine.alerts import generate_alert

arp_table = {}

arp_spoofing_alerts = {}
arp_alert_cooldown = 60 #Seconds

def detect_arp_spoofing(packet):

    if not packet.haslayer(ARP):
        return

    if packet[ARP].op != 2:
        return

    source_ip = packet[ARP].psrc
    source_mac = packet[ARP].hwsrc.lower()
    destination_ip = packet[ARP].pdst
    destination_mac = packet[ARP].hwdst.lower()
    timestamp = float(packet.time)

    
    if source_ip not in arp_table:
        arp_table[source_ip] = source_mac
        return

    original_mac = arp_table[source_ip]

    if original_mac != source_mac:

        last_alert_time = arp_spoofing_alerts.get(
            source_ip, float("-inf")
        )

        if timestamp - last_alert_time >= arp_alert_cooldown:

            generate_alert(
                alert_type="ARP Spoofing",
                severity="High",
                source_ip=source_ip,
                destination_ip=destination_ip,
                description=(
                    f"Potential ARP spoofing detected. "
                    f"Original MAC: {original_mac}. "
                    f"Conflicting MAC: {source_mac}."
                ),
                timestamp=timestamp
            )

            arp_spoofing_alerts[source_ip] = timestamp

                
        