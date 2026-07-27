"""
Main execution script for NetScout.
Orchestrates CLI inputs, validation, port scanning, formatted output, and report saving.
"""

import os
import socket
import config
from typing import List
from scanner import PortScanner
from utils import (
    display_banner,
    validate_ip,
    print_success,
    print_error,
    print_warning,
    print_info,
    measure_time,
    parse_ip_targets,
    save_html_report,
    console
)
from rich.prompt import Prompt
from rich.panel import Panel
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn, TimeRemainingColumn


def get_target_hosts() -> List[str]:
    """
    Prompt the user for target IP address, range, or hostname.
    Parses and returns a list of candidate IP addresses.

    Returns:
        List[str]: A list of target IP addresses.
    """
    while True:
        target_input = Prompt.ask(
            "[bold cyan]Enter target IP address, range, or CIDR[/bold cyan]\n"
            "[dim](e.g., 192.168.1.1-254 or 192.168.1.0/24)[/dim]"
        ).strip()
        
        if not target_input:
            console.print("[bold yellow][!] Input cannot be empty. Please enter a valid target.[/bold yellow]")
            continue

        hosts = parse_ip_targets(target_input)
        if not hosts:
            console.print(f"[bold red][-] No valid targets parsed from '{target_input}'. Please check spelling or syntax.[/bold red]")
            continue

        return hosts


def get_ports_to_scan() -> list:
    """
    Prompt the user for ports to scan.
    Supports single ports, comma-separated lists, and ranges (e.g., 20-80).
    If empty, returns the default list of common ports from the config.

    Returns:
        list: A list of valid integer ports to scan.
    """
    while True:
        ports_input = Prompt.ask(
            "[bold cyan]Enter ports to scan[/bold cyan] [dim](e.g., 80,443 or 20-80)[/dim]\n"
            "[dim][Leave empty for default common ports][/dim]",
            default=""
        ).strip()

        # If user presses Enter without typing, use default ports
        if not ports_input:
            default_ports = list(config.COMMON_DEFAULT_PORTS)
            console.print(f"[bold cyan][*][/bold cyan] Using default common ports: [dim]{default_ports}[/dim]")
            return default_ports

        try:
            # Scenario A: User entered a range (e.g., 20-80)
            if "-" in ports_input:
                parts = ports_input.split("-")
                if len(parts) != 2:
                    raise ValueError("Range format must be 'Start-End' (e.g., 20-80).")
                
                start = int(parts[0].strip())
                end = int(parts[1].strip())
                
                if start < 1 or end > 65535:
                    raise ValueError("Ports must be in the range 1-65535.")
                if start > end:
                    raise ValueError("Start port must be less than or equal to end port.")
                
                return list(range(start, end + 1))

            # Scenario B: User entered single port or comma-separated list (e.g., 80,443)
            else:
                ports_list = []
                for p in ports_input.split(","):
                    p_clean = p.strip()
                    if not p_clean:
                        continue
                    port = int(p_clean)
                    if port < 1 or port > 65535:
                        raise ValueError(f"Port {port} is out of bounds (1-65535).")
                    ports_list.append(port)
                
                if not ports_list:
                    raise ValueError("No valid ports specified.")
                
                # Deduplicate ports while preserving input order
                return list(dict.fromkeys(ports_list))

        except ValueError as e:
            console.print(f"[bold red][-][/bold red] Invalid ports format: {e}. Please try again.")


def run_app() -> None:
    """
    Main flow runner for NetScout.
    """
    # 1. Display the stylized application banner
    display_banner(config.APP_NAME, config.APP_VERSION, config.APP_AUTHOR)

    # 2. Retrieve user input for target hosts/ranges
    target_hosts = get_target_hosts()

    # 3. Retrieve user input for ports to scan
    ports_to_scan = get_ports_to_scan()

    console.print()
    console.print(f"[bold cyan][*][/bold cyan] Target candidates parsed: [bold white]{len(target_hosts)}[/bold white]")
    console.print("[bold cyan][*][/bold cyan] Initiating host discovery... Please stand by.\n")

    # 4. Instantiate the PortScanner
    scanner = PortScanner()

    # Execute host discovery and measure elapsed time using Rich Progress Bar
    with Progress(
        SpinnerColumn(),
        TextColumn("[cyan]{task.description}"),
        BarColumn(bar_width=40, style="dim white", complete_style="cyan"),
        TaskProgressColumn(),
        TimeRemainingColumn(),
        console=console
    ) as progress:
        discovery_task = progress.add_task("Discovering active hosts...", total=len(target_hosts))
        
        def discovery_callback(current: int, total: int):
            progress.update(discovery_task, completed=current)

        with measure_time() as discovery_timer:
            active_hosts = scanner.discover_active_hosts(
                target_hosts,
                max_workers=config.MAX_WORKERS,
                on_progress=discovery_callback
            )

    console.print()
    console.print(f"[bold green][+][/bold green] Host discovery complete in [bold white]{discovery_timer['elapsed']:.2f}[/bold white] seconds!")
    console.print(f"[bold cyan][*][/bold cyan] Active hosts found: [bold green]{len(active_hosts)}[/bold green] / [bold white]{len(target_hosts)}[/bold white]")

    if not active_hosts:
        console.print("[bold yellow][!][/bold yellow] No active hosts discovered. Exiting scout.")
        return

    console.print()
    console.print(f"[bold cyan][*][/bold cyan] Initiating port scans against [bold green]{len(active_hosts)}[/bold green] active host(s).")
    console.print(f"[bold cyan][*][/bold cyan] Total ports to scan per host: [bold white]{len(ports_to_scan)}[/bold white]\n")

    # Execute port scan against active hosts and measure elapsed time
    with Progress(
        SpinnerColumn(),
        TextColumn("[cyan]{task.description}"),
        BarColumn(bar_width=40, style="dim white", complete_style="green"),
        TaskProgressColumn(),
        console=console
    ) as progress:
        active_task = None
        
        def host_start_callback(host: str):
            nonlocal active_task
            if active_task is not None:
                progress.stop_task(active_task)
            active_task = progress.add_task(f"Scanning {host}...", total=len(ports_to_scan))

        def host_progress_callback(current: int, total: int):
            if active_task is not None:
                progress.update(active_task, completed=current)

        with measure_time() as scan_timer:
            scanner.scan_hosts(
                hosts=active_hosts,
                ports=ports_to_scan,
                timeout=config.DEFAULT_TIMEOUT,
                max_workers=config.MAX_WORKERS,
                on_host_start=host_start_callback,
                on_host_progress=host_progress_callback
            )

    console.print()
    
    # 6. Process and display results in a neat, professional layout
    table = Table(
        title="[bold cyan]Port Scan Findings[/bold cyan]",
        border_style="cyan",
        title_style="bold cyan",
        expand=True
    )
    table.add_column("Device / Host", style="cyan", justify="left")
    table.add_column("Port", style="bold white", justify="right")
    table.add_column("Service Name", style="magenta")
    table.add_column("Status", justify="center")
    table.add_column("Banner / Info", style="dim white")

    total_open_ports = 0
    for host_entry in scanner.results.get("hosts", []):
        host = host_entry["host"]
        for result in host_entry.get("results", []):
            port = result["port"]
            status = result["status"]
            service = result["service"]

            display_service = service
            if len(display_service) > 27:
                display_service = display_service[:24] + "..."

            if status == "Open":
                total_open_ports += 1
                status_display = "[bold green]Open[/bold green]"
                
                banner = result.get("banner")
                identified_service = result.get("identified_service")
                banner_display = ""
                if banner:
                    if identified_service:
                        banner_display = f"[bold yellow]({identified_service})[/bold yellow] {banner}"
                    else:
                        cleaned_banner = " ".join(banner.split())
                        if len(cleaned_banner) > 30:
                            cleaned_banner = cleaned_banner[:27] + "..."
                        banner_display = cleaned_banner
            else:
                status_display = "[bold red]Closed[/bold red]"
                banner_display = ""

            table.add_row(host, str(port), display_service, status_display, banner_display)

    console.print(table)
    console.print()

    # 7. Add analytics summary to the scan results structure
    scanner.results["summary"] = {
        "hosts_scanned_count": len(active_hosts),
        "total_open_ports_count": total_open_ports,
        "discovery_duration_seconds": round(discovery_timer["elapsed"], 3),
        "scan_duration_seconds": round(scan_timer["elapsed"], 3)
    }

    # 8. Save the reports to config.OUTPUT_FOLDER/results.json and results.html
    output_filename_json = "results.json"
    output_filename_html = "results.html"
    output_filepath_json = os.path.join(config.OUTPUT_FOLDER, output_filename_json)
    output_filepath_html = os.path.join(config.OUTPUT_FOLDER, output_filename_html)
    
    # Render scan summary Panel
    stats_text = (
        f"[bold cyan]Hosts Scanned:[/bold cyan] {len(active_hosts)}\n"
        f"[bold cyan]Total Open Ports:[/bold cyan] {total_open_ports}\n"
        f"[bold cyan]Discovery Duration:[/bold cyan] {discovery_timer['elapsed']:.2f}s\n"
        f"[bold cyan]Port Scan Duration:[/bold cyan] {scan_timer['elapsed']:.2f}s\n\n"
        f"[bold green]JSON Report:[/bold green] [dim]{output_filepath_json}[/dim]\n"
        f"[bold green]HTML Report:[/bold green] [dim]{output_filepath_html}[/dim]"
    )
    console.print(Panel(
        stats_text,
        title="[bold green]Scan Summary[/bold green]",
        border_style="green",
        expand=False,
        padding=(1, 4)
    ))
    console.print()

    if scanner.save_results(output_filepath_json):
        console.print("[bold green][+][/bold green] JSON report successfully generated!")
    else:
        console.print("[bold red][-][/bold red] Failed to generate JSON scan report file.")

    if save_html_report(output_filepath_html, scanner.results):
        console.print("[bold green][+][/bold green] HTML report successfully generated!")
    else:
        console.print("[bold red][-][/bold red] Failed to generate HTML scan report file.")





if __name__ == "__main__":
    try:
        run_app()
    except KeyboardInterrupt:
        print("\n")
        print_warning("Scan aborted by user (KeyboardInterrupt). Exiting scout.")
