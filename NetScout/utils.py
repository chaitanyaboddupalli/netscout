"""
Utility functions for NetScout, including IP validation, directory creation,
JSON report serialization, timing utilities, and colored console outputs using colorama.
"""

import os
import json
import time
import ipaddress
import platform
import subprocess
import socket
from contextlib import contextmanager
from typing import Any, Dict, Generator, Callable, List
from rich.console import Console
from rich.panel import Panel

console = Console()

# Initialize colorama for colored terminal outputs on all platforms.
# autoreset=True automatically resets the style/color at the end of each print.
try:
    from colorama import init, Fore, Style
    init(autoreset=True)
except ImportError:
    # Fallback to no-op styles if colorama is not installed.
    class DummyColorama:
        def __getattr__(self, name):
            return ""
    Fore = DummyColorama()
    Style = DummyColorama()


def display_banner(app_name: str, version: str, author: str) -> None:
    """
    Display a stylized ASCII banner for the application using Rich.

    Args:
        app_name (str): The name of the application.
        version (str): The current application version.
        author (str): The author/developer name.
    """
    banner_art = r"""
 _   _      _   ____cout 
| \ | | ___| |_/ ___|  ___ ___  _   _| |_ 
|  \| |/ _ \ __\___ \ / __/ _ \| | | | __|
| |\  |  __/ |_ ___) | (_| (_) | |_| | |_ 
|_| \_|\___|\__|____/ \___\___/ \__,_|\__|
    """
    banner_text = f"[bold cyan]{banner_art}[/bold cyan]\n"
    banner_text += f"[bold green]{app_name}[/bold green] - [green]Network Scanning & Security Scout[/green]\n"
    banner_text += f"[dim]Version: {version} | Author: {author}[/dim]"
    
    console.print(Panel(
        banner_text,
        border_style="bright_blue",
        expand=False,
        padding=(1, 4)
    ))
    console.print()



def validate_ip(ip_str: str) -> bool:
    """
    Validate if a string represents a valid IPv4 or IPv6 address.

    Args:
        ip_str (str): The IP address string to validate.

    Returns:
        bool: True if the IP is valid, False otherwise.
    """
    if not ip_str or not isinstance(ip_str, str):
        return False
    try:
        ipaddress.ip_address(ip_str.strip())
        return True
    except ValueError:
        return False


def ensure_directory(directory_path: str) -> bool:
    """
    Create a directory path if it does not already exist.

    Args:
        directory_path (str): The file path/directory path to create.

    Returns:
        bool: True if the directory exists or was created successfully, False otherwise.
    """
    if not directory_path:
        return False
    try:
        os.makedirs(directory_path, exist_ok=True)
        return True
    except Exception as e:
        print_error(f"Failed to create directory '{directory_path}': {e}")
        return False


def save_json_report(filepath: str, data: Dict[str, Any]) -> bool:
    """
    Serialize data to a JSON format file, creating parent directories if needed.

    Args:
        filepath (str): The destination file path.
        data (Dict[str, Any]): The payload data to serialize.

    Returns:
        bool: True if serialization succeeded, False otherwise.
    """
    try:
        parent_dir = os.path.dirname(filepath)
        if parent_dir:
            ensure_directory(parent_dir)
            
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=4, ensure_ascii=False)
        return True
    except Exception as e:
        print_error(f"Failed to save JSON report to '{filepath}': {e}")
        return False


@contextmanager
def measure_time() -> Generator[Dict[str, float], None, None]:
    """
    A context manager to measure execution time of code blocks.

    Yields:
        dict: A dictionary with a single key 'elapsed' that updates upon exit.
        
    Example:
        with measure_time() as timer:
            # Code to time
        print(f"Elapsed: {timer['elapsed']:.2f} seconds")
    """
    timer = {"elapsed": 0.0}
    start_time = time.perf_counter()
    try:
        yield timer
    finally:
        end_time = time.perf_counter()
        timer["elapsed"] = end_time - start_time


def print_success(message: str) -> None:
    """Print a success message highlighted in green."""
    print(f"{Fore.GREEN}[+] {message}{Style.RESET_ALL}")


def print_error(message: str) -> None:
    """Print an error message highlighted in red."""
    print(f"{Fore.RED}[-] {message}{Style.RESET_ALL}")


def print_warning(message: str) -> None:
    """Print a warning message highlighted in yellow."""
    print(f"{Fore.YELLOW}[!] {message}{Style.RESET_ALL}")


def print_info(message: str) -> None:
    """Print an informational message highlighted in blue/cyan."""
    print(f"{Fore.CYAN}[*] {message}{Style.RESET_ALL}")


_bar_fill_char = '■'


def print_progress_bar(iteration: int, total: int, prefix: str = 'Scanning', length: int = 40) -> None:
    """
    Display a colorized progress bar in the console.

    Args:
        iteration (int): Current iteration index.
        total (int): Total iterations to complete.
        prefix (str): Prefix string before the progress bar. Defaults to 'Scanning'.
        length (str): Character length of the progress bar. Defaults to 40.
    """
    global _bar_fill_char
    percent = f"{100 * (iteration / float(total)):.1f}"
    filled_length = int(length * iteration // total)
    bar = _bar_fill_char * filled_length + '-' * (length - filled_length)
    
    # Use Fore.GREEN for the filled portion and Fore.CYAN for progress details
    # Carriage return \r ensures it updates on the same line
    bar_colored = f"{Fore.GREEN}{bar[:filled_length]}{Fore.BLACK}{Style.BRIGHT}{bar[filled_length:]}"
    status_text = f"{Fore.CYAN}{prefix:<12} |{bar_colored}{Fore.CYAN}| {percent}% ({iteration}/{total} ports){Style.RESET_ALL}"
    
    import sys
    try:
        sys.stdout.write(f"\r{status_text}")
        sys.stdout.flush()
    except UnicodeEncodeError:
        # Fallback to standard ASCII character if unicode block character is not supported by terminal encoding
        _bar_fill_char = '#'
        bar = _bar_fill_char * filled_length + '-' * (length - filled_length)
        bar_colored = f"{Fore.GREEN}{bar[:filled_length]}{Fore.BLACK}{Style.BRIGHT}{bar[filled_length:]}"
        status_text = f"{Fore.CYAN}{prefix:<12} |{bar_colored}{Fore.CYAN}| {percent}% ({iteration}/{total} ports){Style.RESET_ALL}"
        try:
            sys.stdout.write(f"\r{status_text}")
            sys.stdout.flush()
        except Exception:
            pass
    
    # If completed, print a newline to move output down
    if iteration == total:
        print()


def parse_ip_targets(target_str: str) -> List[str]:
    """
    Parse a target string which can be a single IP, a hostname, CIDR notation,
    or a range notation (e.g. 192.168.1.1-254 or 192.168.1.1-192.168.1.254).

    Returns:
        List[str]: A list of IP address strings.
    """
    target_str = target_str.strip()
    if not target_str:
        return []

    # Case 1: CIDR notation (e.g., 192.168.1.0/24)
    if '/' in target_str:
        try:
            network = ipaddress.ip_network(target_str, strict=False)
            return [str(ip) for ip in network.hosts()]
        except ValueError:
            pass

    # Case 2: Range notation (e.g., 192.168.1.1-254 or 192.168.1.1-192.168.1.50)
    if '-' in target_str:
        parts = target_str.split('-')
        if len(parts) == 2:
            start_str = parts[0].strip()
            end_str = parts[1].strip()
            
            # If the second part is just a number (the last octet, e.g. 1-254)
            if end_str.isdigit():
                dot_parts = start_str.split('.')
                if len(dot_parts) == 4:
                    base_prefix = '.'.join(dot_parts[:3]) + '.'
                    start_val = int(dot_parts[3])
                    end_val = int(end_str)
                    if 0 <= start_val <= 255 and 0 <= end_val <= 255 and start_val <= end_val:
                        return [f"{base_prefix}{i}" for i in range(start_val, end_val + 1)]
            else:
                # Both parts are full IP addresses (e.g., 192.168.1.10-192.168.1.20)
                try:
                    start_ip = ipaddress.ip_address(start_str)
                    end_ip = ipaddress.ip_address(end_str)
                    if start_ip.version == end_ip.version:
                        start_int = int(start_ip)
                        end_int = int(end_ip)
                        if start_int <= end_int:
                            return [str(ipaddress.ip_address(ip_int)) for ip_int in range(start_int, end_int + 1)]
                except ValueError:
                    pass

    # Case 3: Single IP address or hostname
    if validate_ip(target_str):
        return [target_str]

    # Check if it resolves as hostname
    try:
        resolved_ip = socket.gethostbyname(target_str)
        return [resolved_ip]
    except socket.gaierror:
        pass

    return []


def ping_host(ip: str, timeout_ms: int = 500) -> bool:
    """
    Ping a host to verify if it is active. Uses the OS system ping utility.
    
    Args:
        ip (str): IP address to ping.
        timeout_ms (int): Ping timeout in milliseconds. Defaults to 500ms.

    Returns:
        bool: True if the host responds, False otherwise.
    """
    current_os = platform.system().lower()
    
    # Configure ping command based on OS
    if current_os == "windows":
        cmd = ["ping", "-n", "1", "-w", str(timeout_ms), ip]
    else:
        # For non-Windows, timeout -W is in seconds, min 1
        timeout_sec = str(max(1, timeout_ms // 1000))
        cmd = ["ping", "-c", "1", "-W", timeout_sec, ip]
        
    try:
        result = subprocess.run(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=(timeout_ms / 1000.0) + 1.0  # safety padding
        )
        return result.returncode == 0
    except (subprocess.SubprocessError, subprocess.TimeoutExpired):
        return False


def save_html_report(filepath: str, data: Dict[str, Any]) -> bool:
    """
    Generate and save a premium, modern styled HTML report of the scan results.

    Args:
        filepath (str): The destination HTML file path.
        data (Dict[str, Any]): The scan results payload.

    Returns:
        bool: True if saving succeeded, False otherwise.
    """
    try:
        parent_dir = os.path.dirname(filepath)
        if parent_dir:
            ensure_directory(parent_dir)

        hosts_html = ""
        for host_entry in data.get("hosts", []):
            host_ip = host_entry.get("host")
            results = host_entry.get("results", [])
            
            rows_html = ""
            open_ports = 0
            for r in results:
                port = r.get("port")
                status = r.get("status")
                service = r.get("service")
                banner = r.get("banner", "")
                identified = r.get("identified_service", "")
                
                service_display = service
                if identified:
                    service_display += f" ({identified})"
                
                status_class = "status-open" if status == "Open" else "status-closed"
                if status == "Open":
                    open_ports += 1
                    
                banner_html = f'<code class="banner-text">{banner}</code>' if banner else '<span class="no-banner">No banner grabbed</span>'
                
                rows_html += f"""
                <tr>
                    <td>{port}</td>
                    <td>{service_display}</td>
                    <td><span class="status-badge {status_class}">{status}</span></td>
                    <td>{banner_html}</td>
                </tr>
                """
                
            hosts_html += f"""
            <div class="host-card">
                <div class="host-header">
                    <h3>🖥️ Host: {host_ip}</h3>
                    <span class="host-summary">{open_ports} open port(s) found</span>
                </div>
                <div class="table-container">
                    <table>
                        <thead>
                            <tr>
                                <th>Port</th>
                                <th>Service Name</th>
                                <th>Status</th>
                                <th>Service Banner</th>
                            </tr>
                        </thead>
                        <tbody>
                            {rows_html}
                        </tbody>
                    </table>
                </div>
            </div>
            """

        summary = data.get("summary", {})
        hosts_scanned = summary.get("hosts_scanned_count", data.get("hosts_scanned_count", 0))
        total_open = summary.get("total_open_ports_count", 0)
        scan_duration = summary.get("scan_duration_seconds", 0)
        discovery_duration = summary.get("discovery_duration_seconds", 0)

        html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>NetScout Scan Report</title>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&display=swap" rel="stylesheet">
    <style>
        :root {{
            --bg-color: #0f172a;
            --card-bg: #1e293b;
            --text-main: #f8fafc;
            --text-muted: #94a3b8;
            --cyan: #06b6d4;
            --cyan-glow: rgba(6, 182, 212, 0.15);
            --green: #10b981;
            --green-glow: rgba(16, 185, 129, 0.15);
            --red: #f43f5e;
            --red-glow: rgba(244, 63, 94, 0.15);
            --border: #334155;
        }}
        
        * {{
            box-sizing: border-box;
            margin: 0;
            padding: 0;
        }}
        
        body {{
            font-family: 'Inter', sans-serif;
            background-color: var(--bg-color);
            color: var(--text-main);
            line-height: 1.5;
            padding: 2rem 1rem;
        }}
        
        .container {{
            max-width: 1000px;
            margin: 0 auto;
        }}
        
        header {{
            display: flex;
            align-items: center;
            justify-content: space-between;
            border-bottom: 1px solid var(--border);
            padding-bottom: 1.5rem;
            margin-bottom: 2rem;
        }}
        
        .brand {{
            display: flex;
            align-items: center;
            gap: 0.75rem;
        }}
        
        .brand h1 {{
            font-size: 1.8rem;
            font-weight: 700;
            background: linear-gradient(135deg, var(--cyan), #3b82f6);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }}
        
        .timestamp {{
            font-size: 0.9rem;
            color: var(--text-muted);
        }}
        
        .summary-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
            gap: 1.5rem;
            margin-bottom: 2.5rem;
        }}
        
        .summary-card {{
            background-color: var(--card-bg);
            border: 1px solid var(--border);
            border-radius: 12px;
            padding: 1.5rem;
            display: flex;
            flex-direction: column;
            gap: 0.5rem;
            box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.1), 0 2px 4px -2px rgba(0, 0, 0, 0.1);
        }}
        
        .summary-card .label {{
            font-size: 0.85rem;
            text-transform: uppercase;
            letter-spacing: 0.05em;
            color: var(--text-muted);
            font-weight: 600;
        }}
        
        .summary-card .value {{
            font-size: 1.8rem;
            font-weight: 700;
            color: var(--text-main);
        }}
        
        .summary-card.highlight .value {{
            color: var(--cyan);
            text-shadow: 0 0 10px var(--cyan-glow);
        }}
        
        .host-card {{
            background-color: var(--card-bg);
            border: 1px solid var(--border);
            border-radius: 16px;
            overflow: hidden;
            margin-bottom: 2rem;
            box-shadow: 0 10px 15px -3px rgba(0, 0, 0, 0.1), 0 4px 6px -4px rgba(0, 0, 0, 0.1);
        }}
        
        .host-header {{
            background-color: rgba(255, 255, 255, 0.02);
            padding: 1.25rem 1.5rem;
            border-bottom: 1px solid var(--border);
            display: flex;
            justify-content: space-between;
            align-items: center;
        }}
        
        .host-header h3 {{
            font-size: 1.2rem;
            font-weight: 600;
            color: var(--text-main);
        }}
        
        .host-summary {{
            font-size: 0.85rem;
            background-color: rgba(6, 182, 212, 0.1);
            color: var(--cyan);
            padding: 0.25rem 0.75rem;
            border-radius: 9999px;
            font-weight: 600;
        }}
        
        .table-container {{
            overflow-x: auto;
        }}
        
        table {{
            width: 100%;
            border-collapse: collapse;
            text-align: left;
            font-size: 0.95rem;
        }}
        
        th, td {{
            padding: 1rem 1.5rem;
            border-bottom: 1px solid var(--border);
        }}
        
        th {{
            background-color: rgba(0, 0, 0, 0.15);
            color: var(--text-muted);
            font-weight: 600;
            font-size: 0.85rem;
            text-transform: uppercase;
            letter-spacing: 0.05em;
        }}
        
        tr:last-child td {{
            border-bottom: none;
        }}
        
        tr:hover td {{
            background-color: rgba(255, 255, 255, 0.01);
        }}
        
        .status-badge {{
            display: inline-flex;
            align-items: center;
            font-size: 0.8rem;
            font-weight: 600;
            padding: 0.2rem 0.6rem;
            border-radius: 6px;
            text-transform: uppercase;
        }}
        
        .status-open {{
            background-color: var(--green-glow);
            color: var(--green);
            border: 1px solid rgba(16, 185, 129, 0.3);
        }}
        
        .status-closed {{
            background-color: var(--red-glow);
            color: var(--red);
            border: 1px solid rgba(244, 63, 94, 0.3);
        }}
        
        .banner-text {{
            font-family: monospace;
            background-color: rgba(0, 0, 0, 0.2);
            padding: 0.2rem 0.4rem;
            border-radius: 4px;
            color: #e2e8f0;
            font-size: 0.85rem;
            word-break: break-all;
        }}
        
        .no-banner {{
            color: var(--text-muted);
            font-style: italic;
            font-size: 0.85rem;
        }}
        
        footer {{
            text-align: center;
            margin-top: 3rem;
            color: var(--text-muted);
            font-size: 0.85rem;
            border-top: 1px solid var(--border);
            padding-top: 1.5rem;
        }}
    </style>
</head>
<body>
    <div class="container">
        <header>
            <div class="brand">
                <span style="font-size: 2rem;">🛡️</span>
                <h1>NetScout Report</h1>
            </div>
            <div class="timestamp">
                Report generated automatically
            </div>
        </header>
        
        <div class="summary-grid">
            <div class="summary-card">
                <div class="label">Hosts Scanned</div>
                <div class="value">{hosts_scanned}</div>
            </div>
            <div class="summary-card highlight">
                <div class="label">Open Ports Found</div>
                <div class="value">{total_open}</div>
            </div>
            <div class="summary-card">
                <div class="label">Scan Duration</div>
                <div class="value">{scan_duration:.2f}s</div>
            </div>
            <div class="summary-card">
                <div class="label">Discovery Time</div>
                <div class="value">{discovery_duration:.2f}s</div>
            </div>
        </div>
        
        <h2 style="font-size: 1.4rem; font-weight: 600; margin-bottom: 1.5rem; color: var(--cyan);">🔍 Scanned Targets</h2>
        
        {hosts_html}
        
        <footer>
            NetScout — Network Scanning & Security Scout | Premium HTML Report
        </footer>
    </div>
</body>
</html>
"""
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(html_content)
        return True
    except Exception as e:
        print_error(f"Failed to save HTML report to '{filepath}': {e}")
        return False



