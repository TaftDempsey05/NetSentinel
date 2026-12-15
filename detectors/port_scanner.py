from scapy.all import IP, TCP
from datetime import datetime

connections = {}

port_scan_threshold = 10
port_scan_time_window = 30 #seconds

last_alerts = {}
alert_cooldown = 60 #seconds

def cleanup_connections(timestamp):
    for connection_key in list(connections):
        ports = connections[connection_key]
        for port in list(ports):
            if timestamp - ports[port] > port_scan_time_window:
                del ports[port]
        if not ports:
            del connections[connection_key]

    for connection_key in list(last_alerts):
        if timestamp - last_alerts[connection_key] >= alert_cooldown:
            del last_alerts[connection_key]

        

def detect_port_scan(packet):
    
    if not packet.haslayer(IP) or not packet.haslayer(TCP):
        return

    source_ip = packet[IP].src
    destination_port = packet[TCP].dport
    destination_ip = packet[IP].dst
    tcp_flags = packet[TCP].flags
    timestamp = float(packet.time)

    cleanup_connections(timestamp)

    if (tcp_flags & 0x02) and not (tcp_flags & 0x10): # Just looking for intial SYN packets without ACK

        connection_key = (source_ip, destination_ip)

        if connection_key not in connections:
            connections[connection_key] = {}
        
        ports = connections[connection_key]
        
        ports[destination_port] = timestamp

        if len(ports) >= port_scan_threshold:
            last_alert_time = last_alerts.get(connection_key, float('-inf'))

            if timestamp - last_alert_time >= alert_cooldown:
                
                print(f"Potential port scan detected from {source_ip} to {destination_ip} on ports: {list(ports.keys())}")
                print(f"Time window: {datetime.fromtimestamp(min(ports.values()))} to {datetime.fromtimestamp(max(ports.values()))}")
                print(f"Number of ports scanned: {len(ports)}")
                print(f"Ports: {list(ports.keys())}")
                print(f"First detected at: {datetime.fromtimestamp(min(ports.values()))}, Last detected at: {datetime.fromtimestamp(max(ports.values()))}")

                last_alerts[connection_key] = timestamp