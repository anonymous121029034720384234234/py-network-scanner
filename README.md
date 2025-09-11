# Network Scanner & SSH Security Tester

A comprehensive Python-based network security toolkit for ethical network discovery, port scanning, and SSH security testing.

## ⚠️ **ETHICAL AND LEGAL DISCLAIMER**
**ONLY use these tools and techniques on:**
- Systems you own
- Systems you have explicit written permission to test
- Your own home lab environment
- Official penetration testing engagements with proper authorization

**NEVER use these tools on:**
- Systems you don't own
- Public networks or systems
- Any system without explicit permission

---

## 🚀 **Features**

### Network Scanner (`scanner.py`)
- **Automatic Network Discovery**: Detects your local network range and subnet mask
- **Host Discovery**: Ping sweep to find active hosts on the network
- **Port Scanning**: Comprehensive TCP port scanning with service identification
- **Multi-threaded**: Fast scanning with configurable thread limits
- **Progress Reporting**: Real-time scan progress and results
- **Interactive Menu**: User-friendly options for different scan types

### SSH Security Testing (Integrated)
- **Banner Grabbing**: Identifies SSH software versions
- **Authentication Analysis**: Detects supported authentication methods
- **Weak Credential Testing**: Limited brute force testing with safety limits
- **Configuration Assessment**: Analyzes SSH security settings
- **Vulnerability Detection**: Basic checks for known SSH issues
- **Ethical Safeguards**: Built-in protections against account lockouts
- **Fully Integrated**: No separate scripts needed - all functionality built into main scanner

### Configuration System (`config.py`)
- **Centralized Settings**: All configuration in one place
- **Port Definitions**: Customizable port lists for different scan types
- **SSH Parameters**: Configurable timeouts, retry limits, and security settings
- **Service Mapping**: Comprehensive port-to-service identification
- **Extensible**: Easy to modify and extend for custom environments

---

## 📋 **Installation**

### Prerequisites
```bash
# Python 3.6+ required
python3 --version

# Install required dependencies
pip3 install paramiko
```

### Clone Repository
```bash
git clone https://github.com/anonymous121029034720384234234/py-network-scanner.git
cd py-network-scanner
```

### Make Scripts Executable
```bash
chmod +x scanner.py
chmod +x ssh_security_tester.py
```

---

## 🔧 **Usage**

### Network Scanner

#### Basic Usage
```bash
python3 scanner.py
```

The scanner provides an interactive menu with these options:
1. **Extended Port Scan**: Scans common ports (22, 80, 443, 8080, 21, 23, 25, 53, 110, 143, 993, 995)
2. **Basic Port Scan**: Scans essential ports (22, 80, 443, 8080)
3. **SSH Security Testing**: Discovers SSH services and provides security testing options
4. **Exit**: Quit the application

#### Features in Detail

**Network Discovery**
- Automatically detects your local IP address
- Determines network subnet mask using multiple methods
- Supports macOS, Linux, and Windows
- Falls back to /24 subnet if detection fails

**Host Discovery**
- Multi-threaded ping sweep
- Configurable host limits for large networks
- Progress reporting every 50 hosts
- Cross-platform ping commands

**Port Scanning**
- TCP connect scanning
- Service identification for common ports
- Detailed scan summaries
- Per-host progress reporting

### SSH Security Testing

**All SSH security testing is now integrated into the main scanner:**

```bash
python3 scanner.py
# Choose option 3: SSH Security Testing
# OR scan ports first, then choose SSH testing when prompted
```

**SSH testing is automatically offered when SSH hosts are discovered during any port scan.**

#### What It Tests

**Banner Grabbing**
```
SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1
```
- Identifies SSH software and version
- Helps identify potentially vulnerable versions
- **Risk Level**: Very Low (information gathering only)

**Authentication Method Detection**
- Checks if password authentication is enabled
- Identifies supported authentication methods
- **Risk Level**: Low (no actual login attempts)

**Limited Credential Testing**
- Tests only 50 common username/password combinations
- Includes delays to prevent account lockouts
- Stops immediately if credentials are found
- **Risk Level**: Medium (may trigger security alerts)

**Configuration Analysis**
- Analyzes SSH server responses
- Identifies potential security misconfigurations
- **Risk Level**: Low

---

## 🔍 **Is SSH (Port 22) Dangerous?**

SSH itself is **NOT dangerous** when properly configured. It's actually one of the most secure remote access protocols. However, misconfigurations can create security risks.

### ✅ **Secure SSH Configurations:**
- **Strong authentication**: SSH keys instead of passwords
- **Updated software**: Latest SSH version with security patches
- **Proper access control**: Limited user accounts and permissions
- **Rate limiting**: fail2ban or similar tools to prevent brute force
- **Configuration hardening**: Disabled root login, non-standard ports

### ⚠️ **Security Risks:**
- **Weak passwords**: Default or easily guessable passwords
- **Outdated software**: Known vulnerabilities in old SSH versions
- **Poor configuration**: Root login enabled, no rate limiting
- **Shared accounts**: Multiple users sharing the same credentials

---

## 🎯 **Common SSH Attack Vectors (For Defense)**

### **1. Brute Force Attacks**
- **Attack**: Automated password guessing
- **Defense**: Strong passwords, SSH keys, fail2ban
- **Detection**: Multiple failed login attempts in logs

### **2. Dictionary Attacks**
- **Attack**: Testing common passwords
- **Defense**: Avoid common passwords, use SSH keys
- **Detection**: Pattern of failed logins with common usernames

### **3. SSH Key Exploitation**
- **Attack**: Compromised or weak SSH keys
- **Defense**: Strong key generation, key rotation, passphrase protection
- **Detection**: Unauthorized key access

### **4. Version Exploits**
- **Attack**: Exploiting known SSH vulnerabilities
- **Defense**: Keep SSH software updated
- **Detection**: Unusual connection patterns, system compromise indicators

---

## 🛡️ **SSH Hardening Guide**

### **Basic Hardening**
```bash
# Edit SSH config
sudo nano /etc/ssh/sshd_config

# Recommended settings:
Port 2222                    # Change default port
PermitRootLogin no          # Disable root login
PasswordAuthentication no   # Force SSH key authentication
MaxAuthTries 3              # Limit login attempts
ClientAliveInterval 300     # Auto-logout idle sessions
AllowUsers username         # Restrict user access

# Restart SSH service
sudo systemctl restart sshd
```

### **Advanced Security**
```bash
# Install and configure fail2ban
sudo apt install fail2ban

# Create SSH key pair (client side)
ssh-keygen -t ed25519 -b 4096

# Copy public key to server
ssh-copy-id username@server_ip

# Disable password auth after setting up keys
```

### **Monitoring and Logging**
```bash
# Monitor SSH logs
sudo tail -f /var/log/auth.log

# Check failed login attempts
sudo grep "Failed password" /var/log/auth.log

# Monitor current SSH connections
who
ss -tnlp | grep :22
```

---

## 📊 **Interpreting Results**

### **Green Flags (Good Security):**
- SSH keys required for authentication
- Updated SSH version
- Non-standard SSH port
- Limited authentication methods
- No weak credentials found
- fail2ban or similar protection active

### **Red Flags (Security Issues):**
- Weak or default passwords found
- Outdated SSH software
- Root login enabled
- Password authentication enabled without restrictions
- No rate limiting protection
- Common usernames with weak passwords

### **Sample Output**
```
============================================================
SSH SECURITY SCAN: 192.168.1.100:22
============================================================

🏷️  Banner Information:
SSH Banner: SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1
OpenSSH Version: 8.9p1

🔧 Checking SSH configuration on 192.168.1.100:22
Authentication methods: publickey,password
⚠️  Password authentication is enabled
✅ Public key authentication is supported

🔍 Testing weak credentials on 192.168.1.100:22
⚠️  Using limited attempts to prevent account lockouts
Testing 50 combinations...
Progress: 10/50
Progress: 20/50
...

📊 SCAN SUMMARY for 192.168.1.100:22
----------------------------------------
✅ No weak credentials found in limited test

💡 RECOMMENDATIONS:
   - Use strong, unique passwords
   - Enable SSH key-based authentication
   - Disable password authentication if possible
   - Implement fail2ban or similar protection
   - Keep SSH software updated
   - Consider changing default SSH port
```

---

## 🔧 **Fixing Common Issues**

### **Issue**: Weak Passwords Found
**Solution**: 
```bash
# Force SSH key authentication
echo "PasswordAuthentication no" >> /etc/ssh/sshd_config
sudo systemctl restart sshd

# Generate and deploy SSH keys
ssh-keygen -t ed25519 -b 4096
ssh-copy-id username@target_host
```

### **Issue**: Outdated SSH Version
**Solution**:
```bash
# Update SSH (Ubuntu/Debian)
sudo apt update && sudo apt upgrade openssh-server

# Update SSH (CentOS/RHEL)
sudo yum update openssh-server

# Update SSH (macOS with Homebrew)
brew upgrade openssh
```

### **Issue**: No Rate Limiting
**Solution**:
```bash
# Install and configure fail2ban
sudo apt install fail2ban

# Create custom SSH jail
sudo nano /etc/fail2ban/jail.local

# Add configuration:
[sshd]
enabled = true
port = ssh
filter = sshd
logpath = /var/log/auth.log
maxretry = 3
bantime = 3600
findtime = 600

# Start fail2ban
sudo systemctl enable fail2ban
sudo systemctl start fail2ban
```

---

## 📋 **Testing Checklist**

### **Before Testing:**
- [ ] Confirm you own the target system
- [ ] Document the testing scope and purpose
- [ ] Ensure you have proper authorization
- [ ] Plan for incident response if issues are found
- [ ] Backup important configurations

### **During Testing:**
- [ ] Monitor logs for excessive failed attempts
- [ ] Use conservative settings (low thread counts, delays)
- [ ] Document all findings
- [ ] Stop testing if credentials are found
- [ ] Respect rate limits and system resources

### **After Testing:**
- [ ] Reset any compromised credentials immediately
- [ ] Review and fix identified vulnerabilities
- [ ] Update security configurations
- [ ] Monitor for any security incidents
- [ ] Document remediation steps taken

---

## 🚀 **Example Workflows**

### **Complete Network Security Assessment**
```bash
# 1. Discover network and scan for services
python3 scanner.py
# Choose: Common port scan (option 1)
# When SSH hosts are found, choose 'yes' for SSH security testing

# 2. Alternative: Direct SSH security focus
python3 scanner.py
# Choose: SSH Security Testing (option 3)
```

### **Quick SSH Security Check**
```bash
# Banner grab only
nc target_ip 22

# Check supported auth methods
ssh -o PreferredAuthentications=none target_ip

# Run full security assessment via integrated scanner
python3 scanner.py
# Choose option 3 for SSH Security Testing
```

### **Network Documentation**
```bash
# Discover and document network with SSH testing
python3 scanner.py > network_scan_$(date +%Y%m%d).log
# Choose comprehensive scanning and SSH testing when prompted

# The integrated scanner will handle both port scanning and SSH security testing
# All results are displayed in a single comprehensive report
```

---

## 🛠️ **Technical Implementation Details**

### **Network Discovery Algorithm**
1. **Local IP Detection**: Uses UDP socket to routing table query
2. **Subnet Detection**: Multiple methods (netifaces, ifconfig, ip route)
3. **Fallback Strategy**: Defaults to /24 if detection fails
4. **Cross-platform**: Supports macOS, Linux, and Windows

### **Port Scanning Method**
- **TCP Connect Scans**: Full TCP handshake for reliability
- **Timeout Management**: Configurable timeouts to balance speed/accuracy
- **Thread Pool**: Controlled concurrency to avoid overwhelming targets
- **Service Mapping**: Built-in port-to-service identification

### **SSH Security Testing**
- **Safe Limits**: Maximum 50 credential combinations
- **Delay Implementation**: 0.1s delays between attempts
- **Early Termination**: Stops immediately when credentials found
- **Error Handling**: Graceful handling of connection failures

### **Dependencies**
- **Core Python**: socket, subprocess, threading, ipaddress, time, re, struct
- **External**: paramiko (SSH client library) - **Required for SSH security testing**
- **Optional**: netifaces (enhanced network detection)
- **Configuration**: Centralized in `config.py` with fallback values

---

## 🤝 **Responsible Disclosure**

If you find vulnerabilities in systems you're authorized to test:

1. **Document clearly**: Screenshot, logs, reproduction steps
2. **Report immediately**: Contact system owner or security team
3. **Provide solutions**: Clear remediation steps and timelines
4. **Allow time for fixes**: Reasonable disclosure timeline
5. **Follow guidelines**: Industry-standard responsible disclosure

### **Sample Vulnerability Report**
```
Title: Weak SSH Credentials on Production Server
Severity: High
Affected System: 192.168.1.100:22
Description: Default credentials (admin/admin) allow unauthorized access
Impact: Full system compromise possible
Remediation: 
  1. Change default password immediately
  2. Implement SSH key authentication
  3. Enable fail2ban
  4. Update SSH configuration per hardening guide
Timeline: 7 days for remediation
```

---

## 📚 **Further Learning**

### **Essential Reading**
- **SSH Hardening**: CIS Benchmarks, NIST SP 800-123
- **Network Security**: CompTIA Security+, SANS GCIH
- **Penetration Testing**: OSCP, CEH, GPEN certifications
- **Python Security**: "Black Hat Python" by Justin Seitz

### **Practice Environments**
- **VulnHub**: Vulnerable VMs for practice
- **HackTheBox**: Online penetration testing labs
- **TryHackMe**: Beginner-friendly security challenges
- **DVWA**: Damn Vulnerable Web Application

### **Tools to Explore**
- **nmap**: Advanced network scanning
- **Metasploit**: Penetration testing framework
- **Burp Suite**: Web application security testing
- **Wireshark**: Network protocol analysis

---

## 📄 **License**

This project is for educational and ethical security testing purposes only. Users are responsible for complying with all applicable laws and regulations.

---

## 🤖 **Contributing**

Contributions welcome! Please ensure all contributions:
- Include proper ethical disclaimers
- Follow responsible disclosure principles
- Include comprehensive testing
- Maintain educational focus

---

## 📞 **Support**

For questions, issues, or security concerns:
- Review this README thoroughly
- Check existing issues on GitHub
- Follow responsible disclosure for security findings

**Remember: The goal is to improve security, not cause harm!**
