# nmap-Port-Scanner
Nmap CLI wrapper using python that automates TCP port scanning, input validation, and service/OS reporting. Tested on isolated VirtualBox internal network (Kali Linux to Metasploitable)

built for CMPS-370 Cyber & Network Defense course as final project

*for educational use only, tested in a safe internal network*

## features
- Prompts for target IP, port range, and optional Nmap flags
- Formats results into aligned columns and reports extra info when relevant to scan
- Reports connection states/reasons

## requirements
- Python 3.11
- Nmap installed locally
- python-nmap

## lab environment
- scanner: Kali Linux 2025.4 VM
- target: Metasploitable 2.0.0 VM
- network: Isolated VirtualBox 7.2.4 internal network