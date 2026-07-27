"""
Core port scanner module for NetScout.
Implements the PortScanner class, using standard Python sockets to scan TCP ports.
"""

import socket
import ipaddress
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Dict, Any, Callable, Optional
from services import get_service_name
from utils import save_json_report, print_error, ping_host


def identify_banner_service(banner: str) -> Optional[str]:
    """
    Identify known service signatures from a grabbed banner.
    """
    if not banner:
        return None
    banner_lower = banner.lower()
    if "apache" in banner_lower:
        return "Apache"
    if "nginx" in banner_lower:
        return "nginx"
    if "openssh" in banner_lower:
        return "OpenSSH"
    if "vsftpd" in banner_lower:
        return "vsftpd"
    return None


class PortScanner:
    """
    A beginner-friendly TCP Port Scanner class.
    
    Provides methods to scan individual ports, scan multiple ports in sequence,
    and save the results to a structured JSON file.
    """

    def __init__(self) -> None:
        """
        Initialize the PortScanner.
        
        Creates an empty dictionary to hold the results of the latest port scan.
        """
        self.results: Dict[str, Any] = {}

    def scan_port(self, target: str, port: int, timeout: float = 1.0) -> Dict[str, Any]:
        """
        Scan a single TCP port on a target host and attempt to grab its service banner.

        Args:
            target (str): The target IP address or hostname to scan.
            port (int): The TCP port number to check (e.g., 80, 443).
            timeout (float): Socket connection timeout in seconds. Defaults to 1.0.

        Returns:
            dict: A dictionary containing:
                  - "port": The port number (int)
                  - "status": The status of the port ("Open" or "Closed")
                  - "service": The estimated service name (str)
                  - "banner": The service banner (str, optional)
                  - "identified_service": Identified service name (str, optional)
        """
        # Retrieve the standard service name for this port from services.py
        service_name = get_service_name(port)

        # Create a new socket object
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)

        status = "Closed"
        banner = None

        try:
            s.connect((target, port))
            status = "Open"
            
            # Attempt to read banner. Set a very short non-blocking timeout
            s.settimeout(0.5)
            try:
                # Try reading greeting banner immediately sent by server (SSH, FTP, SMTP, etc.)
                banner_bytes = s.recv(512)
                if banner_bytes:
                    banner = banner_bytes.decode('utf-8', errors='ignore').strip()
                else:
                    # Try prompting web servers by sending a generic HTTP request
                    s.sendall(b"GET / HTTP/1.0\r\n\r\n")
                    banner_bytes = s.recv(512)
                    if banner_bytes:
                        banner = banner_bytes.decode('utf-8', errors='ignore').strip()
            except (socket.timeout, socket.error):
                pass

        except (socket.timeout, socket.error):
            status = "Closed"
        finally:
            s.close()

        # Build output structure
        result = {
            "port": port,
            "status": status,
            "service": service_name
        }
        
        if status == "Open" and banner:
            result["banner"] = banner
            identified = identify_banner_service(banner)
            if identified:
                result["identified_service"] = identified

        return result

    def scan_ports(
        self,
        target: str,
        ports: List[int],
        timeout: float = 1.0,
        max_workers: int = 100,
        on_progress: Optional[Callable[[int, int], None]] = None
    ) -> Dict[str, Any]:
        """
        Scan a list of TCP ports concurrently on a target host.

        Args:
            target (str): The target IP address or hostname.
            ports (list): A list of port numbers (integers) to scan.
            timeout (float): Socket connection timeout in seconds. Defaults to 1.0.
            max_workers (int): The max number of threads to run concurrently. Defaults to 100.
            on_progress (callable): Callback function called with (completed_count, total_count).

        Returns:
            dict: The compiled scan results including metadata and a list of port statuses.
        """
        # Store metadata and initialize empty results list
        self.results = {
            "target": target,
            "timeout": timeout,
            "results": []
        }

        total_ports = len(ports)
        completed_count = 0

        # We'll map each port to its result to maintain original input ordering
        results_by_port = {}

        # Use ThreadPoolExecutor to run tasks concurrently
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            # Submit scan tasks for each port
            future_to_port = {
                executor.submit(self.scan_port, target, port, timeout): port
                for port in ports
            }

            # Process futures as they finish
            for future in as_completed(future_to_port):
                port = future_to_port[future]
                try:
                    result = future.result()
                    results_by_port[port] = result
                except Exception as e:
                    # Fallback in case of unexpected exceptions during connection attempts
                    results_by_port[port] = {
                        "port": port,
                        "status": "Closed",
                        "service": get_service_name(port)
                    }

                completed_count += 1
                if on_progress:
                    on_progress(completed_count, total_ports)

        # Re-construct results in the original requested order
        self.results["results"] = [results_by_port[port] for port in ports]

        return self.results

    def discover_active_hosts(
        self,
        targets: List[str],
        max_workers: int = 100,
        on_progress: Optional[Callable[[int, int], None]] = None
    ) -> List[str]:
        """
        Scan a list of IP targets in parallel using ping to check if they are active.

        Args:
            targets (list): A list of IP addresses to scan.
            max_workers (int): Maximum threads to use. Defaults to 100.
            on_progress (callable): Callback called with (completed_count, total_count).

        Returns:
            List[str]: List of active IP addresses.
        """
        active_hosts = []
        total_targets = len(targets)
        completed_count = 0

        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            # Map future to IP
            future_to_ip = {
                executor.submit(ping_host, ip): ip
                for ip in targets
            }

            for future in as_completed(future_to_ip):
                ip = future_to_ip[future]
                try:
                    is_active = future.result()
                    if is_active:
                        active_hosts.append(ip)
                except Exception:
                    pass
                
                completed_count += 1
                if on_progress:
                    on_progress(completed_count, total_targets)

        # Sort the active hosts IP addresses numerically (ascending)
        try:
            active_hosts.sort(key=lambda ip_str: ipaddress.ip_address(ip_str))
        except Exception:
            active_hosts.sort()

        return active_hosts

    def scan_hosts(
        self,
        hosts: List[str],
        ports: List[int],
        timeout: float = 1.0,
        max_workers: int = 100,
        on_host_start: Optional[Callable[[str], None]] = None,
        on_host_progress: Optional[Callable[[int, int], None]] = None
    ) -> Dict[str, Any]:
        """
        Scan multiple hosts, scanning the specified ports on each.

        Returns:
            dict: Consolidated scan results.
        """
        consolidated = {
            "hosts_scanned_count": len(hosts),
            "ports_scanned_count": len(ports),
            "timeout": timeout,
            "hosts": []
        }

        for host in hosts:
            if on_host_start:
                on_host_start(host)
            
            # Perform scan on the host
            host_scan = self.scan_ports(
                target=host,
                ports=ports,
                timeout=timeout,
                max_workers=max_workers,
                on_progress=on_host_progress
            )
            
            consolidated["hosts"].append({
                "host": host,
                "results": host_scan.get("results", [])
            })

        self.results = consolidated
        return self.results

    def save_results(self, filepath: str) -> bool:
        """
        Save the compiled scan results to a JSON file.

        Args:
            filepath (str): The path to the destination JSON file.

        Returns:
            bool: True if the file was saved successfully, False otherwise.
        """
        if not self.results:
            print_error("No scan results available to save. Please run a scan first.")
            return False

        # Use our utility function from utils.py to serialize the results dictionary
        return save_json_report(filepath, self.results)
