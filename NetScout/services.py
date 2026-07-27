"""
Service mappings and helper functions for identifying network services based on TCP ports.
"""

# A dictionary mapping common TCP ports to their standard service/protocol names.
TCP_SERVICES = {
    20: "FTP-Data (File Transfer Protocol - Data)",
    21: "FTP (File Transfer Protocol - Control)",
    22: "SSH (Secure Shell)",
    23: "Telnet",
    25: "SMTP (Simple Mail Transfer Protocol)",
    53: "DNS (Domain Name System)",
    67: "DHCP Server (Dynamic Host Configuration Protocol)",
    68: "DHCP Client (Dynamic Host Configuration Protocol)",
    80: "HTTP (Hypertext Transfer Protocol)",
    110: "POP3 (Post Office Protocol v3)",
    123: "NTP (Network Time Protocol)",
    135: "MS-RPC (Microsoft RPC Endpoint Mapper)",
    137: "NetBIOS-NS (NetBIOS Name Service)",
    138: "NetBIOS-DGM (NetBIOS Datagram Service)",
    139: "NetBIOS-SSN (NetBIOS Session Service)",
    143: "IMAP (Internet Message Access Protocol)",
    161: "SNMP (Simple Network Management Protocol)",
    389: "LDAP (Lightweight Directory Access Protocol)",
    443: "HTTPS (Hypertext Transfer Protocol Secure)",
    445: "Microsoft-DS (Active Directory, Windows Shares, SMB)",
    587: "SMTP (Secure Mail Submission)",
    993: "IMAPS (Internet Message Access Protocol Secure)",
    995: "POP3S (Post Office Protocol v3 Secure)",
    1433: "MSSQL (Microsoft SQL Server)",
    1521: "Oracle DB (Oracle Database)",
    3306: "MySQL (MySQL Database)",
    3389: "RDP (Remote Desktop Protocol)",
    5432: "PostgreSQL (PostgreSQL Database)",
    5900: "VNC (Virtual Network Computing)",
    6379: "Redis (Remote Dictionary Server)",
    8080: "HTTP-Alt (HTTP Alternate/Proxy)",
}


def get_service_name(port: int) -> str:
    """
    Retrieve the standard service name associated with a given TCP port.

    Args:
        port (int): The TCP port number to check.

    Returns:
        str: The name of the service if known, otherwise "Unknown".
    """
    if not isinstance(port, int):
        try:
            port = int(port)
        except (ValueError, TypeError):
            return "Unknown"

    return TCP_SERVICES.get(port, "Unknown")
