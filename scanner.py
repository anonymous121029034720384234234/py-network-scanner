import socket
import struct

class NetworkScanner:
    def __init__(self):
        self.active_hosts = []

    def get_local_ip(self):
        """
        Get the actual LAN IP (not 127.0.0.1).
        Uses a UDP socket to determine the interface IP.
        """
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            # Doesn't actually send data to 8.8.8.8, just uses routing table
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
        finally:
            s.close()
        return local_ip

    def discover_network_range(self):
        """
        Discover the network range using local IP and subnet mask.
        For now, subnet mask is hardcoded from ifconfig.
        """
        local_ip = self.get_local_ip()

        # Hardcoded subnet (from ifconfig: 255.255.255.0 = /24)
        subnet = "255.255.255.0"

        # Convert to integers for bitwise AND
        ip_int = struct.unpack("!I", socket.inet_aton(local_ip))[0]
        subnet_int = struct.unpack("!I", socket.inet_aton(subnet))[0]

        # Calculate network base address
        network_int = ip_int & subnet_int
        network_addr = socket.inet_ntoa(struct.pack("!I", network_int))

        print(f"Local IP: {local_ip}")
        print(f"Network address: {network_addr}/24")

        return network_addr

if __name__ == "__main__":
    scanner = NetworkScanner()
    network = scanner.discover_network_range()
    print(f"Detected network: {network}")