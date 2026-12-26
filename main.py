from scapy.all import sniff, IP, TCP, UDP , ICMP, ARP
from scapy.all import DNS, DNSQR
from scapy.layers.http import HTTPRequest, HTTPResponse
from datetime import datetime
from detectors.port_scanner import detect_port_scan
from detectors.syn_flood import detect_syn_flood
from detectors.arp_spoofing import detect_arp_spoofing
from detectors.icmp_flood import detect_icmp_flood
from detectors.dns_anomaly import detect_dns_anomaly
from engine.alerts import enable_database_logging

#Scan for networking protocols and report back the results.
def analyze_packet(packet):

    detect_port_scan(packet)
    detect_syn_flood(packet)
    detect_arp_spoofing(packet)
    detect_icmp_flood(packet)
    detect_dns_anomaly(packet)

    if packet.haslayer(IP):
        ip_layer = packet.getlayer(IP)
        print(f"Source IP: {ip_layer.src}, Destination IP: {ip_layer.dst}")

    if packet.haslayer(TCP):
        tcp_layer = packet.getlayer(TCP)
        print(f"TCP Packet: Source Port: {tcp_layer.sport}, Destination Port: {tcp_layer.dport}, tcp_flags: {tcp_layer.flags}")

        if tcp_layer.sport == 443 or tcp_layer.dport == 443:
            print("This is an HTTPS packet.") #HTTPS is encrypted, so we cannot see the content of the packet.

    if packet.haslayer(UDP):
        udp_layer = packet.getlayer(UDP)
        print(f"UDP Packet: Source Port: {udp_layer.sport}, Destination Port: {udp_layer.dport}")

    if packet.haslayer(ICMP):
        icmp_layer = packet.getlayer(ICMP)
        print(f"ICMP Packet: Type: {icmp_layer.type}, Code: {icmp_layer.code}")

    if packet.haslayer(DNS) and packet.haslayer(DNSQR):
        dns_layer = packet.getlayer(DNS)
        dns_query = packet.getlayer(DNSQR)
        print(f"DNS Packet: Query Name: {dns_query.qname.decode()}, Query Type: {dns_query.qtype}, Response Code: {dns_layer.rcode}")
        

    if packet.haslayer(ARP):
        arp_layer = packet.getlayer(ARP)
        print(f"ARP Packet: Source MAC: {arp_layer.hwsrc}, Destination MAC: {arp_layer.hwdst}, Operation: {arp_layer.op}, Sender IP: {arp_layer.psrc}, Target IP: {arp_layer.pdst}")

    if packet.haslayer(HTTPRequest):
        http_layer = packet.getlayer(HTTPRequest)
        print(f"HTTP Request: Method: {http_layer.Method}, Host: {http_layer.Host}, Path: {http_layer.Path}")

    if packet.haslayer(HTTPResponse):
        http_layer = packet.getlayer(HTTPResponse)
        print(f"HTTP Response: Status Code: {http_layer.Status_Code}, Reason Phrase: {http_layer.Reason_Phrase}")

    print("Packet Summary:")
    print(f"length: {len(packet)} bytes")
    print(f"Timestamp: {datetime.fromtimestamp(float(packet.time))}")



def main():

    enable_database_logging()
    
    print("Here are the packet sniffing results:")
    print("Press Ctrl+C to stop sniffing.")
    sniff(prn=analyze_packet, count=10, store=False)

if __name__ == "__main__":
    main()
