from scapy.all import IP, TCP
from detectors.port_scanner import detect_port_scan

for port in range(20, 40):
    packet = IP(
        src = "192.168.1.100",
        dst = "192.168.1.200"
    ) / TCP(
        dport = (443, 80),
        flags = "S"
    )

    detect_port_scan(packet)

print("Test completed. Check the output for potential port scan detection messages.")