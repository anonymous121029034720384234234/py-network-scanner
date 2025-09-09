import socket
import subprocess
import sys
import struct
from datetime import datetime

class NetworkScanner:
    def __init__(self):
        self.target_network = "192.168.20.1" #this is the target network, so this would be the default router ip which can be found by running netstat -nr | grep default
        self.active_hosts = []

    def discover_network_range(self):
        #This gets the local ip using the gethostbyname
        local_ip = socket.gethostbyname(socket.gethostname())

        #This is the hardcoded Subnet Mask which was taken from running ifconfig | grep inet
        subnet = "255.255.255.0"

        #Convert the IP and the Subnet mask into integers
        ip_int = struct.unpack("!I", socket.inet_aton(local_ip))[0]
        subnet_int = struct.unpack("!I", socket.inet_aton(subnet))[0]

        network_int = ip_int & subnet_int
        network_addr = socket.inet_ntoa(struct.pack("!I", network_int))

        print(f"Local IP: {local_ip}")
        print(f"Network address: {network_addr}/24")

        return network_addr
    
if __name__ == "__main__":
    scanner = NetworkScanner()
    network = scanner.discover_network_range()
    print(f"Detected network: {network}")
    