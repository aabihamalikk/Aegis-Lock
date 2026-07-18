# AegisLock Pro 🛡️

A unified Security Operations Center (SOC) and Cryptographic Vault built in Python, engineered to demonstrate multi-layer defense mechanisms — from real-time Deep Packet Inspection (DPI) to military-grade file encryption.

## Overview
AegisLock Pro is an enterprise-grade information security platform designed to address the core pillars of the CIA Triad (Confidentiality, Integrity, and Availability). It bridges the gap between Network Security (IDS/IPS) and Data Protection (Cryptography). The system provides a high-fidelity dashboard to monitor network health, identify malicious traffic patterns, audit rogue services, and manage sensitive data within a secure, authenticated container.

## Features
- 🌐 **Deep Packet Inspection (DPI)** — Real-time network sniffing to identify TLS handshakes, encrypted tunnels, and plaintext leaks.
- 🔍 **Rogue Service Auditor** — Active socket-level scanning to detect unauthorized services based on organization-defined security policies.
- 🗑️ **Intrusion Prevention (IPS)** — Integrated "Cleanup" engine capable of performing active process termination for identified rogue backdoors.
- 🔒 **Hybrid Cryptography** — Industry-standard file protection using AES-256-CBC with RSA-2048 key wrapping and digital signatures.
- 📧 **Automated Incident Response** — Secure SMTP alerting system that dispatches encrypted notifications to administrators upon brute-force detection.
- 📊 **Network Health Analytics** — Continuous heuristic monitoring of latency and connectivity to flag network stability issues instantly.
- 👥 **Role-Based Access Control (RBAC)** — Granular permission management for Administrators and Standard Users with bcrypt hashed authentication.

## Security Concepts Applied
This project is a practical implementation of advanced cybersecurity domains:

| Domain | Application |
|---|---|
| **Confidentiality** | Sensitive files are protected via AES-256; network traffic is analyzed for TLS encryption state. |
| **Integrity** | SHA-256 mathematical hashing ensures data remains untampered; RSA signatures verify authenticity. |
| **IDS / IPS** | Signature-based detection for SYN scans and active mitigation via process termination logic. |
| **Incident Response** | Automated triggers for unauthorized access attempts coupled with real-time SMTP alerting. |

## Tech Stack
- **Language:** Python 3.10+
- **Framework:** Flask (SOC Dashboard)
- **Networking:** Scapy (Packet Analysis), Sockets (Vulnerability Scanning)
- **Cryptography:** Cryptography.io (Primitives), Bcrypt (Password Hashing)
- **Driver:** Npcap (WinPcap-compatible mode)

## Getting Started

### Prerequisites
- Npcap installed with "WinPcap API-compatible mode" enabled.
- Administrative Privileges (Terminal must be run as Administrator for sniffing/cleanup).

### Build & Run
```bash
# Clone the repository
git clone https://github.com/<your-username>/AegisLock-Pro.git
cd AegisLock-Pro

# Install Professional Dependencies
pip install flask cryptography bcrypt scapy requests

# Execute with Elevated Privileges
python AegisLock_Ultimate.py
```

## How It Works
1. **Traffic Analysis** — The engine performs deep inspection of raw hex-streams to classify traffic into Handshakes, Encrypted, or Malicious categories.
2. **Threat Detection** — If a pattern matches a known threat (e.g., a Port Scan or 3 failed logins), a security event is logged and an email alert is dispatched.
3. **Vulnerability Audit** — The system probes local ports and benchmarks them against `policy.json`. Unauthorized ports are flagged as **ROGUE**.
4. **Active Mitigation** — Admins can initiate a "Cleanup" which terminates the rogue service's PID (Process ID) to secure the host.
5. **Secure Storage** — Files are encrypted locally before storage, ensuring that even in a data breach, the payload remains unreadable without the RSA-wrapped key.

## Project Structure
```
AegisLock/
├── AegisLock_Ultimate.py   # Unified Master File (Engine + Dashboard)
├── policy.json             # Security Policy defining Allowed vs Rogue ports
├── requirements.txt        # Enterprise dependencies
├── data/                   # Encrypted Identity DB & Audit Trails
├── vault/                  # Asymmetrically encrypted file storage
├── keys/                   # RSA Public/Private key pairs (PEM format)
└── README.md               # Documentation
```

## Future Roadmap
- Integrate Machine Learning (ML) for anomaly-based intrusion detection.
- Implement Hardware Security Module (HSM) support for key storage.
- Migrate from file-based logging to a centralized ELK stack for large-scale telemetry.

## ⚖️ Ethical Disclosure
This platform is intended for academic research and professional security analysis only. Unauthorized use for network interference or data interception is strictly prohibited. The developers assume no liability for misuse.

---
Developed by Abiha Malik
Computer Science Department — UET Lahore
