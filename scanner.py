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
    
    def scan_ports(self, host, ports=[22, 80, 443, 8080], timeout=1):
        """
        Scan specified ports on a host to check if they are open.
        
        Args:
            host (str): IP address to scan
            ports (list): List of ports to scan (default: common ports)
            timeout (int): Connection timeout in seconds
            
        Returns:
            dict: Dictionary with host as key and list of open ports as value
        """
        open_ports = []
        
        for port in ports:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            
            try:
                # Attempt to connect to the port
                result = sock.connect_ex((host, port))
                if result == 0:
                    open_ports.append(port)
                    print(f"[+] {host}:{port} - OPEN")
                sock.close()
            except socket.gaierror:
                # Could not resolve hostname
                print(f"[-] Could not resolve {host}")
                sock.close()
                break
            except Exception as e:
                # Other connection errors
                sock.close()
                continue
        
        return {host: open_ports}
    
    def scan_all_hosts_ports(self, hosts=None, ports=[22, 80, 443, 8080, 21, 23, 25, 53, 110, 143, 993, 995]):
        """
        Scan ports on all active hosts or a specified list of hosts.
        
        Args:
            hosts (list): List of hosts to scan (if None, uses self.active_hosts)
            ports (list): List of ports to scan
            
        Returns:
            dict: Dictionary with results for each host
        """
        if hosts is None:
            hosts = self.active_hosts
        
        if not hosts:
            print("No hosts to scan. Run ping_sweep first.")
            return {}
        
        print(f"\nScanning ports on {len(hosts)} hosts...")
        print(f"Ports to scan: {ports}")
        
        all_results = {}
        
        for i, host in enumerate(hosts, 1):
            print(f"\n[{i}/{len(hosts)}] Scanning {host}...")
            result = self.scan_ports(host, ports)
            all_results.update(result)
            
            # Show summary for this host
            open_ports = result[host]
            if open_ports:
                print(f"    -> {len(open_ports)} open ports found: {open_ports}")
            else:
                print(f"    -> No open ports found")
        
        return all_results
    
    def get_service_info(self, port):
        """
        Get common service information for a given port.
        
        Args:
            port (int): Port number
            
        Returns:
            str: Common service name for the port
        """
        common_ports = {
            21: "FTP",
            22: "SSH",
            23: "Telnet",
            25: "SMTP",
            53: "DNS",
            80: "HTTP",
            110: "POP3",
            143: "IMAP",
            443: "HTTPS",
            993: "IMAPS",
            995: "POP3S",
            8080: "HTTP-Alt",
            3389: "RDP",
            5432: "PostgreSQL",
            3306: "MySQL"
        }
        return common_ports.get(port, "Unknown")
    
    def print_scan_summary(self, results):
        """
        Print a formatted summary of the port scan results.
        
        Args:
            results (dict): Results from scan_all_hosts_ports
        """
        print("\n" + "="*60)
        print("PORT SCAN SUMMARY")
        print("="*60)
        
        hosts_with_open_ports = {host: ports for host, ports in results.items() if ports}
        
        if not hosts_with_open_ports:
            print("No open ports found on any host.")
            return
        
        for host, ports in hosts_with_open_ports.items():
            print(f"\nHost: {host}")
            print("-" * 30)
            for port in sorted(ports):
                service = self.get_service_info(port)
                print(f"  Port {port:>5} - {service}")
        
        print(f"\nTotal hosts with open ports: {len(hosts_with_open_ports)}")
        total_open_ports = sum(len(ports) for ports in hosts_with_open_ports.values())
        print(f"Total open ports found: {total_open_ports}")
    
    def run_ssh_security_tests(self, ssh_hosts):
        """
        Run SSH security tests on a list of hosts.
        
        Args:
            ssh_hosts (list): List of hosts with SSH open
        """
        print("\n⚠️  WARNING: SSH security testing should only be performed on:")
        print("   - Systems you own")
        print("   - Systems you have explicit permission to test")
        print("   - This may trigger security alerts and account lockouts")
        
        proceed = input("\nDo you want to proceed with SSH security testing? (yes/no): ").lower()
        
        if proceed == 'yes':
            # Check if paramiko is available
            try:
                import paramiko
                print("\n✅ Paramiko is available - running integrated SSH security tests")
                
                # Import SSH security tester functionality
                try:
                    from ssh_security_tester import SSHSecurityTester
                    ssh_tester = SSHSecurityTester()
                    
                    # Test each SSH host
                    for i, host in enumerate(ssh_hosts, 1):
                        print(f"\n{'='*60}")
                        print(f"Testing SSH host {i}/{len(ssh_hosts)}: {host}")
                        print(f"{'='*60}")
                        
                        confirm = input(f"\nTest {host}? (yes/no/quit): ").lower()
                        if confirm == 'quit':
                            break
                        elif confirm == 'yes':
                            try:
                                ssh_tester.security_scan(host, 22)
                            except Exception as e:
                                print(f"Error testing {host}: {e}")
                        else:
                            print(f"Skipping {host}")
                    
                except ImportError:
                    print("\n💡 SSH security tester module not found. Running external command:")
                    import subprocess
                    for host in ssh_hosts:
                        print(f"\nTo test {host}, run:")
                        print(f"   python3 ssh_security_tester.py")
                        print(f"   (Enter {host} when prompted)")
                        break  # Just show instruction for first host
                        
            except ImportError:
                print("\n⚠️  Paramiko not installed. Install with: pip install paramiko")
                print("\n💡 Alternative: Run the SSH tester manually:")
                for host in ssh_hosts:
                    print(f"   python3 ssh_security_tester.py  # Test {host}")
                    break  # Just show instruction for first host
        else:
            print("SSH security testing cancelled.")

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
    
    print(f"\nHost discovery complete!")
    print(f"Active hosts found: {len(active_hosts)}")
    if active_hosts:
        print("Active hosts:", sorted(active_hosts))
        
        # Ask user if they want to perform port scanning
        print("\nWould you like to perform port scanning on the active hosts?")
        print("1. Yes - Scan common ports (22, 80, 443, 8080, 21, 23, 25, 53, 110, 143, 993, 995)")
        print("2. Yes - Scan basic ports only (22, 80, 443, 8080)")
        print("3. SSH Security Testing (scan port 22 and test SSH security)")
        print("4. No - Exit")
        
        port_choice = input("\nChoose an option (1-4): ").strip()
        
        if port_choice == "1":
            # Extended port list
            port_results = scanner.scan_all_hosts_ports()
            scanner.print_scan_summary(port_results)
            
            # Check if SSH hosts were found and offer SSH security testing
            ssh_hosts = [host for host, ports in port_results.items() if 22 in ports]
            if ssh_hosts:
                print(f"\n🔍 Found {len(ssh_hosts)} hosts with SSH (port 22) open: {ssh_hosts}")
                ssh_test = input("\nWould you like to perform SSH security testing on these hosts? (yes/no): ").lower()
                if ssh_test == 'yes':
                    scanner.run_ssh_security_tests(ssh_hosts)
                    
        elif port_choice == "2":
            # Basic port list
            basic_ports = [22, 80, 443, 8080]
            port_results = scanner.scan_all_hosts_ports(ports=basic_ports)
            scanner.print_scan_summary(port_results)
            
            # Check if SSH hosts were found and offer SSH security testing
            ssh_hosts = [host for host, ports in port_results.items() if 22 in ports]
            if ssh_hosts:
                print(f"\n🔍 Found {len(ssh_hosts)} hosts with SSH (port 22) open: {ssh_hosts}")
                ssh_test = input("\nWould you like to perform SSH security testing on these hosts? (yes/no): ").lower()
                if ssh_test == 'yes':
                    scanner.run_ssh_security_tests(ssh_hosts)
        elif port_choice == "3":
            # SSH Security Testing
            print("\n🔒 SSH Security Testing Mode")
            print("First scanning for SSH services (port 22)...")
            ssh_results = scanner.scan_all_hosts_ports(ports=[22])
            
            # Find hosts with SSH open
            ssh_hosts = [host for host, ports in ssh_results.items() if 22 in ports]
            
            if ssh_hosts:
                print(f"\nFound {len(ssh_hosts)} hosts with SSH open: {ssh_hosts}")
                scanner.run_ssh_security_tests(ssh_hosts)
            else:
                print("\nNo hosts found with SSH (port 22) open.")
        else:
            print("Exiting without port scan...")
    else:
        print("No active hosts found to scan ports on.")
