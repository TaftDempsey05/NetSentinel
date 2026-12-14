from scapy.all import IP, TCP
from detectors.port_scanner import detect_port_scan


def simulate_scan(source_ip, destination_ip, start_time):

    for port in range(20, 30):

        packet = IP(
            src=source_ip,
            dst=destination_ip
        ) / TCP(
            dport=port,
            flags="S"
        )

        packet.time = start_time

        detect_port_scan(packet)


print("\nTest 1: Initial scan")
simulate_scan("192.168.1.100", "192.168.1.200", 1000.0)

print("\nTest 2: During cooldown")
simulate_scan("192.168.1.100", "192.168.1.200", 1030.0)

print("\nTest 3: After cooldown")
simulate_scan("192.168.1.100", "192.168.1.200", 1065.0)

print("\nTest 4: Different source IP")
simulate_scan("192.168.1.101", "192.168.1.200", 1070.0)

print("\nTesting completed.")