#!/usr/bin/env python3

from scanner import NetworkScanner
import ipaddress

# Test the automatic network detection
scanner = NetworkScanner()
network_str = scanner.discover_network_range()
print(f"\nDetected network: {network_str}")

# For testing, let's just scan a small range around your IP
network = ipaddress.ip_network(network_str)
local_ip = scanner.get_local_ip()
local_ip_obj = ipaddress.ip_address(local_ip)

# Create a smaller test range (e.g., just 10 IPs around your IP)
start_offset = max(0, int(local_ip_obj) - int(network.network_address) - 5)
end_offset = min(int(network.broadcast_address) - int(network.network_address), 
                 int(local_ip_obj) - int(network.network_address) + 5)

test_ips = []
for i in range(start_offset, end_offset + 1):
    test_ip = network.network_address + i
    test_ips.append(str(test_ip))

print(f"\nTesting {len(test_ips)} IPs around your local IP:")
print(f"Range: {test_ips[0]} to {test_ips[-1]}")

# Create a small test network for scanning
test_network = f"{network.network_address}/{network.prefixlen}"
print(f"\nScanning test range...")

# Override the ping_sweep method to only test our small range
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
import subprocess
import sys

def test_ping_sweep(scanner, test_ips):
    found = []
    lock = threading.Lock()
    
    def worker(ip):
        if sys.platform == "win32":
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
    
    with ThreadPoolExecutor(max_workers=10) as executor:
        futures = [executor.submit(worker, ip) for ip in test_ips]
        for _ in as_completed(futures):
            pass
    
    return found

active_hosts = test_ping_sweep(scanner, test_ips)

print(f"\nScan complete!")
print(f"Active hosts found: {len(active_hosts)}")
if active_hosts:
    print("Active hosts:", active_hosts)
