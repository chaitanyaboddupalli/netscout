"""
Configuration settings for the NetScout cybersecurity scanning tool.
This module defines application-wide constants used to configure scanning defaults,
timeouts, output folders, and target ports.
"""

import os

# --- Application Metadata ---

# The name of the application, used for branding, CLI headers, and report generation.
APP_NAME = "NetScout"

# The current version of the application, outputted during --version calls and in report metadata.
APP_VERSION = "1.0.0"

# The author/maintainer of the project, included in generated reports and metadata.
APP_AUTHOR = "Chaitu"


# --- Network & Scanning Settings ---

# Default socket timeout in seconds. Defines how long the scanner will wait for a connection
# response before considering a port closed or filtered. A value of 2.0 seconds strikes a balance
# between scanning speed and reliability on typical networks.
DEFAULT_TIMEOUT = 2.0

# A tuple of common network ports to scan by default when no specific ports are requested.
# Includes standard service ports like HTTP, HTTPS, SSH, FTP, Telnet, SMTP, DNS, and RDP.
COMMON_DEFAULT_PORTS = (
    21,   # FTP
    22,   # SSH
    23,   # Telnet
    25,   # SMTP
    53,   # DNS
    80,   # HTTP
    110,  # POP3
    143,  # IMAP
    443,  # HTTPS
    3389, # RDP
)


# --- Multithreading & Concurrency Settings ---

# Maximum number of worker threads to use for parallel scanning.
# Allows scanning up to 100 ports simultaneously as requested.
MAX_WORKERS = 100


# --- File System & Storage Settings ---

# The relative or absolute path to the directory where scanning output (like JSON or text reports)
# will be saved. Initialized dynamically using the current file path to maintain portability.
OUTPUT_FOLDER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "output")
