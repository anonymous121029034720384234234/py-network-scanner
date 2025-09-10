import socket
import struct
import sys
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
import ipaddress
import subprocess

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
        subnet = "255.255.240.0"

        # Convert to integers for bitwise AND
        ip_int = struct.unpack("!I", socket.inet_aton(local_ip))[0]
        subnet_int = struct.unpack("!I", socket.inet_aton(subnet))[0]

        # Calculate network base address
        network_int = ip_int & subnet_int
        network_addr = socket.inet_ntoa(struct.pack("!I", network_int))

        print(f"Local IP: {local_ip}")
        print(f"Network address: {network_addr}/20")

        return f"{network_addr}/20"

    def ping_sweep(self, network):
        
        net = ipaddress.ip_network(network, strict=False)

        print(f"Scanning Network {network}...")
        found = []
        lock = threading.Lock()

        def worker(ip):
            ip = str(ip)
            if sys.platform.contains("win"):
                cmd = ["ping", "-n", "1", "-n", "1000", ip]
            else:
                cmd = ["ping", "-c", "1", ip]
            
            try:
                result = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                if result.returncode == 0:
                    with lock:
                        found.append(ip)
                        print(f"[+] Host active: {ip}")
            except Exception as e:
                print(f"Error pinging {ip}: {e}")
        
        with ThreadPoolExecutor(max_workers=100) as executor:
            futures = [executor.submit(worker, ip) for ip in net.hosts()]
            for _ in as_completed(futures):
                pass

        self.active_hosts.extend(found)
        return self.active_hosts

if __name__ == "__main__":
    scanner = NetworkScanner()
    network = scanner.discover_network_range()
    active_hosts = scanner.ping_sweep(network)

    print(f"\nDetected network: {network}")
    print(f"Active hosts found: {len(active_hosts)}")
    print("Hosts:", active_hosts)