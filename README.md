# 🚀 ROCKED

**R**econnaissance & **O**ffensive **C**ybersecurity **K**it for **E**numeration & **D**etection

A modern, GUI-based penetration testing assistant designed to streamline web application security assessments. Built for ethical hackers, security researchers, and CTF enthusiasts.

![Python](https://img.shields.io/badge/python-3.8+-blue.svg)
![License](https://img.shields.io/badge/license-MIT-green.svg)
![Platform](https://img.shields.io/badge/platform-linux%20%7C%20windows%20%7C%20macos-lightgrey.svg)

## Features

### 💉 SQL Injection Detection
- **Error-based Detection**: Identifies database errors indicating SQL injection
- **Boolean-based Detection**: Detects differences in true/false responses
- **Time-based Detection**: Tests for blind SQL injection using delays
- **UNION-based Detection**: Determines column count for UNION attacks
- **Auto Database Detection**: Identifies MySQL, PostgreSQL, MSSQL, Oracle, SQLite
- **Smart Recommendations**: Suggests next steps based on findings

### 🔍 Web Enumeration
- **Directory Enumeration**: Discovers hidden paths and admin panels
- **Port Scanning**: Scans common ports with service identification
- **Subdomain Discovery**: Finds subdomains using DNS resolution
- **Header Analysis**: Security header assessment and cookie analysis
- **Robots.txt/Sitemap**: Extracts disallowed paths and site structure

### 🖥️ Web Fingerprinting
- **CMS Detection**: WordPress, Drupal, Joomla, Magento, Shopify
- **Framework Detection**: Laravel, Django, ASP.NET, Rails, Flask, Express
- **Server Detection**: Apache, Nginx, IIS, Tomcat, with version extraction
- **WAF Detection**: Cloudflare, AWS WAF, Imperva, ModSecurity, etc.
- **OS Detection**: Windows/Linux inference from response characteristics
- **JavaScript Libraries**: jQuery, React, Angular, Vue.js, Bootstrap

### ⚠️ Vulnerability Lookup
- **CVE Search**: Query NVD database for known vulnerabilities
- **Product Search**: Find CVEs by product name and version
- **Exploit References**: Links to Exploit-DB, GitHub PoCs, PacketStorm
- **Severity Filtering**: Filter by CVSS score and exploit availability
- **Notable CVEs**: Quick reference to high-profile vulnerabilities

### 🎨 Modern GUI
- **Dark Theme**: Easy on the eyes for long sessions
- **Animated Home Screen**: Rotating Falcon 9-style rocket
- **Terminal Output**: Real-time color-coded logging
- **Tabbed Interface**: Easy navigation between modules
- **Threaded Operations**: Non-blocking UI during scans

## Installation

### Prerequisites
- Python 3.8 or higher
- pip (Python package manager)

### Quick Install (Kali Linux)

```bash
# Clone the repository
git clone https://github.com/yourusername/ROCKED.git
cd ROCKED

# Install dependencies
pip install -r requirements.txt

# Run ROCKED
python rocked.py
```

### Manual Installation

```bash
# Install core dependencies
pip install customtkinter Pillow requests

# Clone and run
git clone https://github.com/yourusername/ROCKED.git
cd ROCKED
python rocked.py
```

## Usage

### Basic Workflow

1. **Launch ROCKED**
   ```bash
   python rocked.py
   ```

2. **Start with Fingerprinting**
   - Enter target URL
   - Click "Fingerprint" to identify technologies
   - Note detected CMS, server, and versions

3. **Run Enumeration**
   - Discover directories and open ports
   - Check for sensitive files
   - Identify attack surface

4. **Test for SQL Injection**
   - Enter URL with parameters
   - Select detection methods
   - Review findings and recommendations

5. **Lookup Vulnerabilities**
   - Search by detected product/version
   - Check for known CVEs and exploits
   - Follow recommended exploitation paths

### Example: Testing a CTF Box

```
1. Fingerprint http://10.10.10.x
   → Detected: Apache 2.4.49, PHP 7.4

2. Enumerate directories
   → Found: /admin, /phpmyadmin, /.git

3. Search vulnerabilities for "Apache 2.4.49"
   → CVE-2021-41773 (Path Traversal - CRITICAL)

4. Test SQL injection on login form
   → Boolean-based injection detected

5. Follow recommendations for exploitation
```

## Screenshots

```
┌─────────────────────────────────────────────────────────┐
│  🚀 ROCKED                                              │
│  ═══════════════════════════════════════════════════   │
│                                                         │
│  ┌─────────┐                                           │
│  │ 🏠 Home │  ╔═══════════════════════════════════╗   │
│  │ 💉 SQLi │  ║     R O C K E D                   ║   │
│  │ 🔍 Enum │  ║                                    ║   │
│  │ 🖥️ FP   │  ║      [Animated Rocket]            ║   │
│  │ ⚠️ Vuln │  ║                                    ║   │
│  └─────────┘  ╚═══════════════════════════════════╝   │
│                                                         │
│  ┌─────────────────────────────────────────────────┐   │
│  │ Terminal Output                                  │   │
│  │ [*] Starting scan...                            │   │
│  │ [+] Found vulnerable parameter: id              │   │
│  │ [!] SQL Injection detected!                     │   │
│  └─────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────┘
```

## Modules

### sqli_detector.py
SQL injection detection engine with support for multiple techniques and database types.

### web_fingerprint.py
Technology fingerprinting using header analysis, HTML patterns, and path probing.

### enumerator.py
Multi-threaded enumeration for directories, ports, subdomains, and more.

### vuln_lookup.py
CVE lookup using the NVD API with filtering and exploit reference generation.

## Legal Disclaimer

⚠️ **IMPORTANT**: This tool is designed for **authorized security testing only**.

- Only use on systems you own or have explicit written permission to test
- Unauthorized access to computer systems is illegal
- The developers are not responsible for misuse of this tool
- Always follow responsible disclosure practices

By using ROCKED, you agree to use it ethically and legally.

## Contributing

Contributions are welcome! Please feel free to submit pull requests.

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Submit a pull request

## Roadmap

- [ ] Session management and result export
- [ ] Custom wordlist support
- [ ] Proxy support (Burp/ZAP integration)
- [ ] Report generation (HTML/PDF)
- [ ] Plugin system for custom modules
- [ ] API mode for automation

## License

MIT License - see LICENSE file for details.

## Acknowledgments

- Built with [CustomTkinter](https://github.com/TomSchimansky/CustomTkinter)
- Vulnerability data from [NVD](https://nvd.nist.gov/)
- Inspired by the security research community

---

**Happy Hacking! 🎯**

*Remember: With great power comes great responsibility.*
