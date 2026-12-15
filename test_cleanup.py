from detectors.port_scanner import (
    connections,
    last_alerts,
    cleanup_connections
)

connection_key = ("192.168.1.100", "192.168.1.200")

connections[connection_key] = {
    22: 1000.0,
    80: 1000.0
}

last_alerts[connection_key] = 1000.0

print("\nBefore cleanup:")
print("Connections:", connections)
print("Last alerts:", last_alerts)

cleanup_connections(1040.0)

print("\nAfter 40 seconds:")
print("Connections:", connections)
print("Last alerts:", last_alerts)

cleanup_connections(1070.0)

print("\nAfter 70 seconds:")
print("Connections:", connections)
print("Last alerts:", last_alerts)