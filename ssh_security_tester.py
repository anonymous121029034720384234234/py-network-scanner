#!/usr/bin/env python3
"""
SSH Security Tester - FOR EDUCATIONAL/TESTING PURPOSES ONLY
Only use this on networks you own or have explicit permission to test!

This script tests SSH security by:
1. Banner grabbing to identify SSH version
2. Testing for common weak passwords (dictionary attack)
3. Checking for common usernames
4. Testing SSH configuration weaknesses
"""

import socket
import paramiko
import threading
import time
from concurrent.futures import ThreadPoolExecutor
import sys

class SSHSecurityTester:
    def __init__(self):
        # Common weak passwords - add more as needed
        self.common_passwords = [
            'admin', 'password', '123456', 'root', 'toor', 'pass', 'test',
            'guest', 'administrator', '12345', 'qwerty', 'letmein', 'welcome',
            'monkey', '1234', 'password123', 'admin123', 'root123', 'user',
            'pi', 'raspberry', 'ubuntu', 'centos', 'oracle', 'postgres'
        ]
        
        # Common usernames to test
        self.common_usernames = [
            'root', 'admin', 'administrator', 'user', 'test', 'guest', 'pi',
            'ubuntu', 'centos', 'oracle', 'postgres', 'mysql', 'ftp', 'www',
            'nginx', 'apache', 'daemon', 'bin', 'sys', 'sync', 'games', 'man',
            'mail', 'news', 'uucp', 'proxy', 'www-data', 'backup', 'list',
            'nobody', 'systemd-network', 'systemd-resolve'
        ]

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

    def test_ssh_connection(self, host, username, password, port=22, timeout=3):
        """
        Test a single SSH connection attempt.
        """
        try:
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            
            client.connect(
                hostname=host,
                port=port,
                username=username,
                password=password,
                timeout=timeout,
                allow_agent=False,
                look_for_keys=False
            )
            
            # If we get here, authentication succeeded
            client.close()
            return True
            
        except paramiko.AuthenticationException:
            return False  # Authentication failed (expected)
        except paramiko.SSHException as e:
            if "Authentication failed" in str(e):
                return False
            else:
                print(f"SSH Error for {host}: {e}")
                return False
        except Exception as e:
            print(f"Connection error to {host}: {e}")
            return False

    def brute_force_test(self, host, port=22, max_workers=5):
        """
        Test common username/password combinations.
        LIMITED TO PREVENT ACCOUNT LOCKOUTS!
        """
        print(f"\n🔍 Testing weak credentials on {host}:{port}")
        print("⚠️  Using limited attempts to prevent account lockouts")
        
        found_credentials = []
        attempts = 0
        max_attempts = 50  # Limit attempts to prevent lockouts
        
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
                time.sleep(0.1)
        
        return found_credentials

    def check_ssh_config(self, host, port=22):
        """
        Check SSH configuration for security issues.
        """
        print(f"\n🔧 Checking SSH configuration on {host}:{port}")
        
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

    def security_scan(self, host, port=22):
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
                
                # Check for known vulnerable versions (simplified check)
                vulnerable_versions = ["7.4", "6.6", "5.3"]  # Examples
                for vuln_ver in vulnerable_versions:
                    if vuln_ver in version_part:
                        print(f"⚠️  Potentially vulnerable version detected!")
            except:
                pass
        
        # 2. Configuration check
        self.check_ssh_config(host, port)
        
        # 3. Weak credential testing
        credentials_found = self.brute_force_test(host, port)
        
        # 4. Summary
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
            'weak_credentials': credentials_found
        }

def main():
    print("SSH Security Tester")
    print("⚠️  FOR EDUCATIONAL PURPOSES ONLY!")
    print("⚠️  ONLY USE ON NETWORKS YOU OWN OR HAVE PERMISSION TO TEST!")
    
    # Get target from user
    target = input("\nEnter target IP address: ").strip()
    port = input("Enter SSH port (default 22): ").strip() or "22"
    
    try:
        port = int(port)
    except ValueError:
        print("Invalid port number")
        sys.exit(1)
    
    # Confirmation
    print(f"\n⚠️  You are about to test SSH security on {target}:{port}")
    confirm = input("Are you authorized to test this target? (yes/no): ").lower()
    
    if confirm != 'yes':
        print("Testing cancelled.")
        sys.exit(0)
    
    # Run the test
    tester = SSHSecurityTester()
    results = tester.security_scan(target, port)

if __name__ == "__main__":
    # Check if paramiko is available
    try:
        import paramiko
    except ImportError:
        print("Error: paramiko library is required.")
        print("Install with: pip install paramiko")
        sys.exit(1)
    
    main()
