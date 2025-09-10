import socket
import struct
import sys
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
import ipaddress
import subprocess
import re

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

    def get_network_info_alternative(self, ip):
        """
        Alternative method using netifaces library (if available).
        Install with: pip install netifaces
        """
        try:
            import netifaces
            
            # Get all network interfaces
            for interface in netifaces.interfaces():
                addrs = netifaces.ifaddresses(interface)
                if netifaces.AF_INET in addrs:
                    for addr_info in addrs[netifaces.AF_INET]:
                        if addr_info['addr'] == ip:
                            netmask = addr_info['netmask']
                            # Convert netmask to CIDR
                            netmask_int = struct.unpack("!I", socket.inet_aton(netmask))[0]
                            cidr = bin(netmask_int).count('1')
                            return cidr
        except ImportError:
            pass  # netifaces not available, fall back to system commands
        except Exception as e:
            print(f"Error using netifaces: {e}")
        
        return None

    def get_network_info(self, ip):
        """
        Get network interface information for the given IP address.
        Returns the network range in CIDR notation.
        """
        try:
            if sys.platform == "darwin":  # macOS
                result = subprocess.run(["ifconfig"], capture_output=True, text=True)
                output = result.stdout
                
                # Find the interface with our IP
                lines = output.split('\n')
                for line in lines:
                    if ip in line and 'inet ' in line:
                        # Extract netmask using regex
                        netmask_match = re.search(r'netmask\s+(0x[a-fA-F0-9]+)', line)
                        if netmask_match:
                            # Convert hex netmask to CIDR
                            hex_netmask = netmask_match.group(1)
                            netmask_int = int(hex_netmask, 16)
                            cidr = bin(netmask_int).count('1')
                            return cidr
                        
                        # Alternative: look for dotted decimal netmask
                        netmask_match = re.search(r'netmask\s+(\d+\.\d+\.\d+\.\d+)', line)
                        if netmask_match:
                            netmask = netmask_match.group(1)
                            netmask_int = struct.unpack("!I", socket.inet_aton(netmask))[0]
                            cidr = bin(netmask_int).count('1')
                            return cidr
            
            elif sys.platform.startswith("linux"):
                # For Linux systems
                result = subprocess.run(["ip", "route", "show"], capture_output=True, text=True)
                for line in result.stdout.split('\n'):
                    if ip in line and "/" in line:
                        # Extract CIDR from route output
                        match = re.search(r'(\d+\.\d+\.\d+\.\d+)/(\d+)', line)
                        if match:
                            return int(match.group(2))
            
            elif sys.platform.startswith("win"):
                # For Windows systems
                result = subprocess.run(["ipconfig", "/all"], capture_output=True, text=True, shell=True)
                output = result.stdout
                # Windows parsing would be more complex - implement if needed
                pass
                
        except Exception as e:
            print(f"Error detecting network info: {e}")
        
        # Fallback to /24 if detection fails
        print("Could not detect subnet mask, defaulting to /24")
        return 24

    def discover_network_range(self):
        """
        Discover the network range using local IP and automatically detected subnet mask.
        """
        local_ip = self.get_local_ip()
        
        # Try alternative method first (netifaces), then fall back to system commands
        cidr = self.get_network_info_alternative(local_ip)
        if cidr is None:
            cidr = self.get_network_info(local_ip)
        
        # Create network object and get network address
        ip_obj = ipaddress.IPv4Interface(f"{local_ip}/{cidr}")
        network = ip_obj.network
        
        print(f"Local IP: {local_ip}")
        print(f"Detected subnet mask: /{cidr}")
        print(f"Network address: {network}")
        
        return str(network)

    def ping_sweep(self, network, max_hosts=None, progress=True):
        """Ping sweep with optional host limiting and progress reporting."""
        net = ipaddress.ip_network(network, strict=False)
        hosts = list(net.hosts())
        
        if max_hosts and max_hosts < len(hosts):
            hosts = hosts[:max_hosts]
            print(f"Limiting scan to first {max_hosts} hosts")
        
        total_hosts = len(hosts)
        print(f"Scanning {total_hosts} hosts in network {network}...")
        
        found = []
        lock = threading.Lock()
        completed = 0

        def worker(ip):
            nonlocal completed
            ip = str(ip)
            if sys.platform.startswith("win"):
                cmd = ["ping", "-n", "1", "-w", "1000", ip]
            else:
                cmd = ["ping", "-c", "1", "-W", "1", ip]

            try:
                result = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                if result.returncode == 0:
                    with lock:
                        found.append(ip)
                        print(f"[+] Host active: {ip}")
            except Exception as e:
                print(f"Error pinging {ip}: {e}")
            
            with lock:
                completed += 1
                if progress and completed % 50 == 0:  # Progress every 50 hosts
                    percent = (completed / total_hosts) * 100
                    print(f"Progress: {completed}/{total_hosts} ({percent:.1f}%) - Found: {len(found)}")
        
        max_workers = min(100, total_hosts)  # Don't use more workers than hosts
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = [executor.submit(worker, ip) for ip in hosts]
            for _ in as_completed(futures):
                pass

        self.active_hosts.extend(found)
        return found

if __name__ == "__main__":
    scanner = NetworkScanner()
    network = scanner.discover_network_range()
    
    # Calculate total hosts in network
    net = ipaddress.ip_network(network)
    total_hosts = net.num_addresses - 2  # Exclude network and broadcast
    
    print(f"\nDetected network: {network}")
    print(f"Total hosts in network: {total_hosts}")
    
    if total_hosts > 500:
        print(f"\nWarning: This network is large ({total_hosts} hosts).")
        print("Scanning all hosts may take a very long time.")
        print("\nOptions:")
        print("1. Scan first 100 hosts (recommended for testing)")
        print("2. Scan first 500 hosts")
        print("3. Scan all hosts (may take 30-60 minutes)")
        print("4. Exit")
        
        choice = input("\nChoose an option (1-4): ").strip()
        
        if choice == "1":
            max_hosts = 100
        elif choice == "2":
            max_hosts = 500
        elif choice == "3":
            max_hosts = None
        else:
            print("Exiting...")
            sys.exit(0)
    else:
        max_hosts = None
    
    active_hosts = scanner.ping_sweep(network, max_hosts=max_hosts)
    
    print(f"\nScan complete!")
    print(f"Active hosts found: {len(active_hosts)}")
    if active_hosts:
        print("Active hosts:", sorted(active_hosts))
