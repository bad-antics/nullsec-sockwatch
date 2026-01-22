# 🔌 NullSec SockWatch

<div align="center">

![Nim](https://img.shields.io/badge/Nim-1.6+-FFE953?style=for-the-badge&logo=nim&logoColor=black)
![Security](https://img.shields.io/badge/Security-Hardened-red?style=for-the-badge&logo=shield)
![Memory Safe](https://img.shields.io/badge/Memory-Safe-green?style=for-the-badge)
![License](https://img.shields.io/badge/License-Proprietary-purple?style=for-the-badge)

**Hardened Socket Connection Monitor**

*Python-like syntax with compile-time safety*

[Features](#features) • [Installation](#installation) • [Usage](#usage) • [Security](#security)

</div>

---

## 🎯 Overview

NullSec SockWatch is a hardened socket connection monitor written in Nim. It provides real-time visibility into network connections with security analysis and threat detection capabilities.

## ✨ Features

- **🔌 Connection Monitoring** - Real-time socket connection tracking
- **🔍 Process Identification** - Links connections to owning processes
- **🛡️ Threat Detection** - Identifies suspicious network activity
- **📊 Statistics** - Comprehensive connection analytics
- **⚡ High Performance** - Native compiled speed

## 🛡️ Security Hardening

```
┌─────────────────────────────────────────────┐
│        NullSec SockWatch v2.0.0            │
├─────────────────────────────────────────────┤
│  ✓ Memory-Safe by Default (GC)             │
│  ✓ Compile-time Type Checking              │
│  ✓ No Null Pointer Dereferences            │
│  ✓ Bounds-Checked Arrays/Strings           │
│  ✓ Effect System for Side Effects          │
│  ✓ Strong Typing with Generics             │
│  ✓ Result Types (No Exceptions in Core)    │
└─────────────────────────────────────────────┘
```

### Why Nim?

| Feature | Benefit |
|---------|---------|
| **Python-like syntax** | Easy to read and audit |
| **Compile-time checks** | Catch bugs before runtime |
| **Memory safety** | GC with safety guarantees |
| **Option types** | No null dereferences |
| **Effect system** | Track side effects |

## 📦 Installation

### From Source

```bash
# Clone the repository
git clone https://github.com/bad-antics/nullsec-sockwatch.git
cd nullsec-sockwatch

# Build with Nim
nimble build -d:release

# Or compile directly
nim c -d:release -o:nullsec-sockwatch sockwatch.nim
```

### Requirements

- Nim 1.6.0 or later
- Linux (uses /proc filesystem)

## 🚀 Usage

```bash
# Monitor all connections
sudo ./nullsec-sockwatch

# Show all connections (including TIME_WAIT)
sudo ./nullsec-sockwatch --all

# Statistics only
./nullsec-sockwatch --stats

# Security findings only
sudo ./nullsec-sockwatch --findings

# Filter by PID
sudo ./nullsec-sockwatch --pid 1234

# Show help
./nullsec-sockwatch --help
```

## 📊 Output Example

```
███████╗ ██████╗  ██████╗██╗  ██╗██╗    ██╗ █████╗ ████████╗ ██████╗██╗  ██╗
██╔════╝██╔═══██╗██╔════╝██║ ██╔╝██║    ██║██╔══██╗╚══██╔══╝██╔════╝██║  ██║
███████╗██║   ██║██║     █████╔╝ ██║ █╗ ██║███████║   ██║   ██║     ███████║
╚════██║██║   ██║██║     ██╔═██╗ ██║███╗██║██╔══██║   ██║   ██║     ██╔══██║
███████║╚██████╔╝╚██████╗██║  ██╗╚███╔███╔╝██║  ██║   ██║   ╚██████╗██║  ██║
╚══════╝ ╚═════╝  ╚═════╝╚═╝  ╚═╝ ╚══╝╚══╝ ╚═╝  ╚═╝   ╚═╝    ╚═════╝╚═╝  ╚═╝
                 bad-antics • Socket Connection Monitor

[*] Connection Statistics
  Total Connections:    47
  Established:          12
  Listening:            8
  TIME_WAIT:            27
  TCP Connections:      45
  UDP Connections:      2
  Unique Remote IPs:    6

[*] Active Connections
  Proto    Local Address            Remote Address           State        PID      Process
  --------------------------------------------------------------------------------------------------------
  tcp      0.0.0.0:22               0.0.0.0:0                LISTEN       1234     sshd
  tcp      192.168.1.100:45678      93.184.216.34:443        ESTABLISHED  5678     firefox

[*] Security Findings
  Critical: 0
  High:     1
  Medium:   2

  [HIGH] Suspicious Port
    Connection to known suspicious port 4444
    192.168.1.100:54321 -> 10.0.0.5:4444 (nc)

[!] Found 3 security findings
```

## 🔒 Detection Categories

| Category | Severity | Description |
|----------|----------|-------------|
| **Backdoor Port** | Critical | Listening on known backdoor ports |
| **Suspicious Port** | High | Connections to suspicious ports |
| **Privileged Port** | Medium | Services on ports < 1024 |
| **Hidden Process** | Medium | Connection from unreadable process |
| **External Connection** | Low | Established external connections |

### Monitored Suspicious Ports

- 4444, 5555, 6666 (Common reverse shells)
- 31337 (Elite/leet port)
- 1234 (Generic backdoor)
- 9001 (Tor default)
- 3389 (RDP)

## 🔧 Build Options

```bash
# Debug build
nim c -o:nullsec-sockwatch sockwatch.nim

# Release build (optimized)
nim c -d:release -o:nullsec-sockwatch sockwatch.nim

# Danger build (maximum speed, less safety)
nim c -d:danger -o:nullsec-sockwatch sockwatch.nim

# Build with nimble
nimble build
nimble build -d:release
```

## 📜 License

NullSec Proprietary License - See LICENSE file for details.

## 👤 Author

**bad-antics**
- GitHub: [@bad-antics](https://github.com/bad-antics)
- Website: [bad-antics.github.io](https://bad-antics.github.io)
- Discord: [discord.gg/killers](https://discord.gg/killers)

---

<div align="center">

**Part of the NullSec Security Framework**

*"Python-like elegance with systems programming power"*

</div>
