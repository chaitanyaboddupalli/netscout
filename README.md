# 🛡️ NetScout — Network Scan & Security Scout

[![Python Version](https://img.shields.io/badge/python-3.8%2B-blue.svg)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-windows%20%7C%20linux%20%7C%20macos-lightgrey.svg)]()

**NetScout** is a professional-grade, modular TCP port scanner and security scout application written in Python. Designed for security enthusiasts, system administrators, and developers, it provides a clean, robust, and interactive terminal interface to scan and audit network hosts.

---

## Features

- **Standard Socket Connections**: Uses native Python `socket` module to perform reliable TCP handshakes.
- **DNS Hostname Resolution**: Validates input directly or dynamically resolves hostnames (e.g., `google.com`) to IP addresses.
- **Flexible Port Specification**:
  - Scan common default ports automatically (31 standard services).
  - Scan user-defined ports (comma-separated, e.g., `22,80,443`).
  - Scan custom ranges (hyphen-separated, e.g., `20-100`).
- **Rich Terminal Interface**: Colorful, intuitive console output powered by `colorama` with custom status markers.
- **Detailed JSON Reporting**: Automatically generates and saves persistent reports with metadata, individual port findings, and summary statistics to `output/results.json`.
- **Timing and Performance**: Measures and prints the precise duration of scan operations.

---

## Architecture

NetScout is structured strictly adhering to Python best practices, keeping configuration, logic, and presentation decoupled:

- **`config.py`**: Global application configuration, constants, metadata, default timeouts, common port listings, and output directory definitions.
- **`services.py`**: Static library mapping of common TCP ports to their official/standard services.
- **`utils.py`**: Helper utilities for IP validation, file output management, custom styling, banner loading, and performance tracking.
- **`scanner.py`**: The core scanner component implementing socket-level TCP operations.
- **`main.py`**: Command Line Interface (CLI) controller that manages user prompts, parses commands, executes scans, and handles interrupts.

---

##  Folder Structure

```text
NetScout/
│
├── main.py            # CLI Controller & Application Entry Point
├── scanner.py         # Socket Connection & Scan Logic (PortScanner Class)
├── services.py        # TCP Port to Service Name Mappings
├── utils.py           # Helper Functions (IP validation, file management, banner, colors)
├── config.py          # Application Constants & Default Configurations
├── requirements.txt   # Third-Party Dependencies
├── README.md          # Project Documentation
├── LICENSE            # Licensing Terms
├── .gitignore         # Version Control Exclusions
│
├── output/            # Saved Scan Reports (e.g., results.json)
└── screenshots/       # Saved UI Demonstration Images
```

---

## 🛠️ Installation

### Prerequisites
- Python 3.8 or higher.
- `pip` (Python package installer).

### Step-by-Step Setup

1. **Clone the Repository**
   ```bash
   git clone https://github.com/chaitanyaboddupalli/netscout.git
   cd netscout
   ```

2. **Set Up a Virtual Environment (Recommended)**
   ```bash
   python -m venv venv
   # On Windows
   .\venv\Scripts\activate
   # On macOS/Linux
   source venv/bin/activate
   ```

3. **Install Dependencies**
   ```bash
   pip install -r netscout/requirements.txt
   ```

---

## 💻 Usage

Run the scanner directly from the terminal:

```bash
python netscout/main.py
```


### Interactive Execution Prompts
1. **Target**: Enter a valid IPv4/IPv6 address or a hostname (e.g., `127.0.0.1` or `scanme.nmap.org`).
2. **Ports**: Press **Enter** to scan common ports, specify a list (`22,80,443`), or define a range (`1-100`).

---

## 📄 Example Output

```text
 _   _      _   ____cout 
| \ | | ___| |_/ ___|  ___ ___  _   _| |_ 
|  \| |/ _ \ __\___ \ / __/ _ \| | | | __|
| |\  |  __/ |_ ___) | (_| (_) | |_| | |_ 
|_| \_|\___|\__|____/ \___\___/ \__,_|\__|
    
  [NetScout - Network Scanning & Security Scout]
  Version: 1.0.0 | Author: Chaitu
==================================================

Enter target IP address or Hostname: scanme.nmap.org
[*] Validating host 'scanme.nmap.org' via DNS resolution...
[+] Resolved hostname 'scanme.nmap.org' to IP: 45.33.32.156
Enter ports to scan (e.g., 80,443 or 20-80)
[Leave empty for default common ports]: 21-25

[*] Scout initiated against target: 45.33.32.156
[*] Total ports to scan: 5
[*] Scanning in progress... Please stand by.

=================================================================
PORT     | SERVICE NAME                           | STATUS    
=================================================================
21       | FTP (File Transfer Protocol - Control) | Closed    
22       | SSH (Secure Shell)                     | Open      
23       | Telnet                                 | Closed    
24       | Unknown                                | Closed    
25       | SMTP (Simple Mail Transfer Protocol)   | Closed    
=================================================================
[+] Port scan complete!
[*] Total open ports found: 1
[*] Scan duration: 5.34 seconds

[*] Saving report to 'C:\Users\chaitu\tech\netscout\NetScout\output\results.json'...
[+] Report successfully generated!
```

---

##  Screenshots

*Place screenshot assets under `screenshots/` and embed them here.*

*(Example UI Rendering)*
![Console Demo](screenshots/console_run.png)# 🛡️ NetScout — Network Scan & Security Scout

[![Python Version](https://img.shields.io/badge/python-3.8%2B-blue.svg)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-windows%20%7C%20linux%20%7C%20macos-lightgrey.svg)]()

**NetScout** is a professional-grade, modular TCP port scanner and security scout application written in Python. Designed for security enthusiasts, system administrators, and developers, it provides a clean, robust, and interactive terminal interface to scan and audit network hosts.

---

## Features

- **Standard Socket Connections**: Uses native Python `socket` module to perform reliable TCP handshakes.
- **DNS Hostname Resolution**: Validates input directly or dynamically resolves hostnames (e.g., `google.com`) to IP addresses.
- **Flexible Port Specification**:
  - Scan common default ports automatically (31 standard services).
  - Scan user-defined ports (comma-separated, e.g., `22,80,443`).
  - Scan custom ranges (hyphen-separated, e.g., `20-100`).
- **Rich Terminal Interface**: Colorful, intuitive console output powered by `colorama` with custom status markers.
- **Detailed JSON Reporting**: Automatically generates and saves persistent reports with metadata, individual port findings, and summary statistics to `output/results.json`.
- **Timing and Performance**: Measures and prints the precise duration of scan operations.

---

## Architecture

NetScout is structured strictly adhering to Python best practices, keeping configuration, logic, and presentation decoupled:

- **`config.py`**: Global application configuration, constants, metadata, default timeouts, common port listings, and output directory definitions.
- **`services.py`**: Static library mapping of common TCP ports to their official/standard services.
- **`utils.py`**: Helper utilities for IP validation, file output management, custom styling, banner loading, and performance tracking.
- **`scanner.py`**: The core scanner component implementing socket-level TCP operations.
- **`main.py`**: Command Line Interface (CLI) controller that manages user prompts, parses commands, executes scans, and handles interrupts.

---

##  Folder Structure

```text
NetScout/
│
├── main.py            # CLI Controller & Application Entry Point
├── scanner.py         # Socket Connection & Scan Logic (PortScanner Class)
├── services.py        # TCP Port to Service Name Mappings
├── utils.py           # Helper Functions (IP validation, file management, banner, colors)
├── config.py          # Application Constants & Default Configurations
├── requirements.txt   # Third-Party Dependencies
├── README.md          # Project Documentation
├── LICENSE            # Licensing Terms
├── .gitignore         # Version Control Exclusions
│
├── output/            # Saved Scan Reports (e.g., results.json)
└── screenshots/       # Saved UI Demonstration Images
```

---

## 🛠️ Installation

### Prerequisites
- Python 3.8 or higher.
- `pip` (Python package installer).

### Step-by-Step Setup

1. **Clone the Repository**
   ```bash
   git clone https://github.com/yourusername/NetScout.git
   cd NetScout
   ```

2. **Set Up a Virtual Environment (Recommended)**
   ```bash
   python -m venv venv
   # On Windows
   .\venv\Scripts\activate
   # On macOS/Linux
   source venv/bin/activate
   ```

3. **Install Dependencies**
   ```bash
   pip install -r NetScout/requirements.txt
   ```

---

## 💻 Usage

Run the scanner directly from the terminal:

```bash
python NetScout/main.py
```

### Interactive Execution Prompts
1. **Target**: Enter a valid IPv4/IPv6 address or a hostname (e.g., `127.0.0.1` or `scanme.nmap.org`).
2. **Ports**: Press **Enter** to scan common ports, specify a list (`22,80,443`), or define a range (`1-100`).

---

## 📄 Example Output

```text
 _   _      _   ____cout 
| \ | | ___| |_/ ___|  ___ ___  _   _| |_ 
|  \| |/ _ \ __\___ \ / __/ _ \| | | | __|
| |\  |  __/ |_ ___) | (_| (_) | |_| | |_ 
|_| \_|\___|\__|____/ \___\___/ \__,_|\__|
    
  [NetScout - Network Scanning & Security Scout]
  Version: 1.0.0 | Author: Chaitu
==================================================

Enter target IP address or Hostname: scanme.nmap.org
[*] Validating host 'scanme.nmap.org' via DNS resolution...
[+] Resolved hostname 'scanme.nmap.org' to IP: 45.33.32.156
Enter ports to scan (e.g., 80,443 or 20-80)
[Leave empty for default common ports]: 21-25

[*] Scout initiated against target: 45.33.32.156
[*] Total ports to scan: 5
[*] Scanning in progress... Please stand by.

=================================================================
PORT     | SERVICE NAME                           | STATUS    
=================================================================
21       | FTP (File Transfer Protocol - Control) | Closed    
22       | SSH (Secure Shell)                     | Open      
23       | Telnet                                 | Closed    
24       | Unknown                                | Closed    
25       | SMTP (Simple Mail Transfer Protocol)   | Closed    
=================================================================
[+] Port scan complete!
[*] Total open ports found: 1
[*] Scan duration: 5.34 seconds

[*] Saving report to 'C:\Users\chaitu\tech\netscout\NetScout\output\results.json'...
[+] Report successfully generated!
```

---


## thical Use Statement

> [!CAUTION]
> **Unauthorized scanning of network networks or remote computer resources is illegal.**
> 
> NetScout is built exclusively for educational, personal network administration, and authorized security assessment purposes. Never target public networks, domains, or infrastructure without explicit, written authorization from the system owners. The author accepts no liability and is not responsible for any misuse or damage caused by this software.

---

##  License

Distributed under the MIT License. See [LICENSE](LICENSE) for more details.


---

## 🔮 Future Improvements

- **Asynchronous / Threaded Scans**: Leverage Python's `asyncio` or `concurrent.futures` to execute multi-port scans parallelly, dramatically increasing velocity.
- **Service Version Detection**: Send protocol-specific payloads (e.g., SSH init strings, HTTP GETs) to probe and print service version banners.
- **UDP Port Scanning**: Add socket-level support to map UDP endpoints.
- **Visual HTML Reports**: Export scan details to rich, styled HTML dashboards in addition to JSON outputs.

---

## Ethical Use Statement

> [!CAUTION]
> **Unauthorized scanning of network networks or remote computer resources is illegal.**
> 
> NetScout is built exclusively for educational, personal network administration, and authorized security assessment purposes. Never target public networks, domains, or infrastructure without explicit, written authorization from the system owners. The author accepts no liability and is not responsible for any misuse or damage caused by this software.

---

##  License

Distributed under the MIT License. See [LICENSE](LICENSE) for more details.
