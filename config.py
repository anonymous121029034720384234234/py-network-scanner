#!/usr/bin/env python3
"""
Network Scanner Configuration

Configuration settings for the network scanner and SSH security tester.
"""

# Default ports for scanning
DEFAULT_PORTS = {
    'basic': [22, 80, 443, 8080],
    'common': [22, 80, 443, 8080, 21, 23, 25, 53, 110, 143, 993, 995],
    'extended': [21, 22, 23, 25, 53, 80, 110, 143, 443, 993, 995, 8080, 3389, 5432, 3306]
}

# SSH Security Testing Configuration
SSH_CONFIG = {
    'max_credential_attempts': 50,
    'connection_timeout': 3,
    'banner_timeout': 5,
    'max_workers': 5,
    'delay_between_attempts': 0.1,  # seconds
    'auto_vulnerability_analysis': True,  # Automatically run vulnerability analysis
    'show_exploitation_details': True  # Show detailed exploitation information
}

# Network scanning configuration
NETWORK_CONFIG = {
    'ping_timeout': 1,
    'max_ping_workers': 100,
    'progress_interval': 50,  # Show progress every N hosts
    'large_network_threshold': 500  # Ask user for confirmation above this
}

# Common service mappings
SERVICE_PORTS = {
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
    3306: "MySQL",
    1433: "MSSQL",
    5000: "UPnP",
    8443: "HTTPS-Alt",
    9200: "Elasticsearch",
    27017: "MongoDB"
}

# SSH Security - Common weak credentials
COMMON_PASSWORDS = [
    'admin', 'password', '123456', 'root', 'toor', 'pass', 'test',
    'guest', 'administrator', '12345', 'qwerty', 'letmein', 'welcome',
    'monkey', '1234', 'password123', 'admin123', 'root123', 'user',
    'pi', 'raspberry', 'ubuntu', 'centos', 'oracle', 'postgres'
]

COMMON_USERNAMES = [
    'root', 'admin', 'administrator', 'user', 'test', 'guest', 'pi',
    'ubuntu', 'centos', 'oracle', 'postgres', 'mysql', 'ftp', 'www',
    'nginx', 'apache', 'daemon', 'bin', 'sys', 'sync', 'games', 'man',
    'mail', 'news', 'uucp', 'proxy', 'www-data', 'backup', 'list',
    'nobody', 'systemd-network', 'systemd-resolve'
]

# Known vulnerable SSH versions (examples)
VULNERABLE_SSH_VERSIONS = [
    "7.4",  # CVE-2018-15473
    "6.6",  # Various CVEs
    "5.3",  # Multiple vulnerabilities
    "4.3",  # Legacy version
]

# Advanced Evasion Configuration
EVASION_CONFIG = {
    'enable_adaptive_delays': True,
    'max_delay_seconds': 30,
    'min_delay_seconds': 0.5,
    'connection_timeout': 10,
    'banner_timeout': 15,
    'auth_timeout': 15,
    'max_consecutive_failures': 15,
    'skip_threshold': 5,
    'stealth_mode_default': True,
    'randomize_connection_order': True,
    'business_hours_multiplier': 1.5,
    'off_hours_multiplier': 0.8
}

# Output formatting
OUTPUT_CONFIG = {
    'use_colors': True,
    'verbose': False,
    'show_timestamps': False
}

# File paths
PATHS = {
    'log_dir': './logs',
    'output_dir': './output',
    'wordlist_dir': './wordlists'
}
