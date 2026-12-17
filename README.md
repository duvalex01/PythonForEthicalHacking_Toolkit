# Python Ethical Hacking Toolkit

A modular, menu-driven Python toolkit for authorized penetration testing and blue-team labs, run from a single entry point (`python3 toolkit.py`). It brings together reconnaissance, monitoring and cryptography tools, validates every input before use, logs its actions and can export results to JSON or CSV.

Capstone project for **Python for Ethical Hackers (CBRS-2010)**.
Author: Duvalex Yemeli Mbabap

> **For authorized, environment-only use.** Only test systems you own or have explicit permission to test. Do not scan, capture traffic from or attack institutional infrastructure, public systems or other students' environments.

## Tools

| # | Tool | Category | Implementation |
|---|------|----------|----------------|
| 1 | DNS Lookup | Reconnaissance | Native Python (`dnspython`) |
| 2 | Nmap Scanner | Reconnaissance | External tool (Nmap via `subprocess.run`) |
| 3 | DNS Query Monitor | Monitoring and Defense | Native Python (`scapy`) |
| 4 | Fernet Encrypt/Decrypt | Cryptography | Native Python (`cryptography`) |

**Features**

- Menu-based interface with category submenus; enter `b` at any prompt to go back
- Input validation before any tool runs (IP addresses, hostnames, files, interfaces, numbers)
- Centralized logging to `logs/toolkit.log`
- JSON and CSV export of lookup and capture results to `exports/`
- No hardcoded targets, IP addresses, domains or ports

## Requirements

- Kali Linux (tested in VMware Workstation) with Python 3
- Nmap
- Python libraries listed in `requirements.txt`: `dnspython`, `cryptography`, `scapy`
- Root privileges (`sudo`) for the DNS Query Monitor only

## Installation

```bash
# 1. Clone the repository (it is private: sign in with your GitHub credentials or SSH key)
git clone https://github.com/duvalex01/PythonForEthicalHacking_Toolkit.git
cd PythonForEthicalHacking_Toolkit

# 2. Install Nmap (Skip this part if you already have Nmap installed)
sudo apt update
sudo apt install -y nmap

# 3. Create a virtual environment and install the Python libraries
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Running the toolkit

```bash
source venv/bin/activate        # if the virtual environment is not active
python3 toolkit.py
```

The DNS Query Monitor needs root to capture packets. Start the toolkit with the virtual environment's own Python so that `sudo` can see the installed libraries:

```bash
sudo venv/bin/python toolkit.py or sudo python3 toolkit.py
```

Main menu:

```
[1] Reconnaissance and Scanning Tools
[2] Monitoring and Defense Tools
[3] Cryptography Tools
[0] Exit
```

## Usage

### 1. DNS Lookup (Reconnaissance)

`Reconnaissance and Scanning Tools > DNS Lookup`

Enter a domain name. The tool queries A, AAAA, MX, NS and TXT records and offers to export the results.

```
Domain name (b = back): example.com
A     172.66.147.243
AAAA  2606:4700:10::6814:179a
MX    0 .
NS    hera.ns.cloudflare.com.
TXT   "v=spf1 -all"
Export results? [j]son / [c]sv / [n]o:
```

Invalid names (`bad_host!`, empty input) and domains that do not exist are reported without crashing.

### 2. Nmap Scanner (Reconnaissance)

`Reconnaissance and Scanning Tools > Nmap Scanner (profiles)`

Enter a target IP address or hostname, then pick one of three fixed scan profiles. Users never type raw Nmap flags, which prevents argument injection.

| Profile | Nmap arguments |
|---------|----------------|
| 1. Quick scan (top 100 ports) | `-F -T4` |
| 2. Service/version detection | `-sT -sV -T4` |
| 3. Full TCP scan (1-65535) | `-sT -p- -T4` |

Only scan `127.0.0.1` or machines in your own lab. To create a safe target, start a local web server in another terminal:

```bash
python3 -m http.server 8000 --bind 127.0.0.1
```

### 3. DNS Query Monitor (Monitoring and Defense)

`Monitoring and Defense Tools > DNS Query Monitor` (requires `sudo`, see above)

Captures plain DNS queries (UDP port 53) seen on your machine and prints the time, source IP, domain and record type. Prompts:

- Packets to capture (`0` = no limit)
- Seconds to capture (Enter = 30)
- Network interface, for example `eth0` (Enter = default)
- Log file to append to (Enter = none)

Generate traffic from a second terminal on your own VM, for example `dig example.com`. Press `Ctrl+C` to stop early. Results can be exported to JSON or CSV.

```
[2026-12-16 18:08:39] DNS query from 192.168.140.146 for example.org. (A)
[2026-12-16 18:08:39] DNS query from 192.168.140.146 for example.org. (AAAA)
```

### 4. Fernet Encrypt/Decrypt (Cryptography)

`Cryptography Tools`

- **Generate Fernet key:** creates a key file with owner-only permissions (`600`). It never overwrites an existing file.
- **Encrypt a file:** writes `<file>.enc`. Press Enter at the key prompt to generate a new key automatically (saved as `<file>.key`).
- **Decrypt a file:** needs the key file. A wrong key, a corrupted file or a file that is not encrypted gives a clear error. The output name drops the `.enc` suffix, or gets `.dec` otherwise.

The tool asks before overwriting any existing output file. Keep key files secret: `*.key` files are listed in `.gitignore` and must never be committed.

## Project structure

```
.
├── toolkit.py                    # single entry point and main menu
├── modules/
│   ├── reconning.py              # DNS lookup, Nmap scanner
│   ├── monitoring.py             # DNS query monitor
│   ├── encrypting_decrypting.py  # Fernet key generation, encryption, decryption
│   └── utils.py                  # validation, prompts, logging, export helpers
├── tests/                        # sample file for encryption tests
├── docs/                         # proposal, test documentation and screenshots
├── requirements.txt
├── .gitignore
└── README.md
```

## Output files

| Path | Contents |
|------|----------|
| `logs/toolkit.log` | Log of every tool run and error |
| `exports/` | JSON and CSV result files, named with a timestamp |

Both folders are created automatically and are ignored by Git.

## Security design

- All input is validated in `utils.py` before any tool or external program runs
- Nmap is called with an argument list and never with `shell=True`, using fixed scan profiles only
- Packet capture checks for root and explains how to run correctly instead of failing
- Key files are created with mode `600` and refuse to overwrite existing files
- Timeouts and exceptions are handled for DNS queries, Nmap runs and packet capture

## Testing

The test documentation in `docs/` lists 15 test cases (7 successful execution, 8 error handling) with expected results, actual results, pass/fail status and screenshots stored in `docs/screenshots/`. To repeat the tests:

1. Start the local web server (`python3 -m http.server 8000 --bind 127.0.0.1`) for the Nmap tests.
2. Use `tests/sample.txt` for the encryption tests.
3. Use `dig example.com` in a second terminal to generate traffic for the DNS monitor test.

## Troubleshooting

| Problem | Fix |
|---------|-----|
| "Packet capture needs root" | Start with `sudo venv/bin/python toolkit.py` |
| `ModuleNotFoundError` for scapy, dns or cryptography | Activate the virtual environment and run `pip install -r requirements.txt` |
| "Nmap is not installed" | `sudo apt install nmap` |
| "File logging disabled" after using sudo | A sudo run created `logs/` as root. Fix with `sudo chown -R $USER logs exports` |
| `Permission denied` reading a key or output file | Files created with sudo belong to root. Use `sudo chown $USER <file>` |

## Related projects

These public projects were consulted for design ideas and comparison. This toolkit is separate work and does not reuse their code.

- [drsh4rky/hacking-with-python](https://github.com/drsh4rky/hacking-with-python): menu-driven Python hacking tools
- [issu321/Cyber-Security-Python](https://github.com/issu321/Cyber-Security-Python): terminal security toolkit
- [HalilDeniz/DNSWatch](https://github.com/HalilDeniz/DNSWatch): Scapy DNS sniffer
- [Vishnu9604/NetSentry](https://github.com/Vishnu9604/NetSentry): Scapy-based monitoring
- [bennetsharwin/python-nmap-network-scanner](https://github.com/bennetsharwin/python-nmap-network-scanner): Nmap network scanner in Python
- [usd-markus/dnsrecon](https://github.com/usd-markus/dnsrecon): DNS enumeration
- [iunary/securo](https://github.com/iunary/securo): Fernet file encryption
