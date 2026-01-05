# 🔍 MDIntel

<p align="center">
  <img src="https://img.shields.io/badge/Version-1.0.0-blue?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Python-3.10+-green?style=for-the-badge&logo=python" />
  <img src="https://img.shields.io/badge/Flask-3.0+-red?style=for-the-badge&logo=flask" />
  <img src="https://img.shields.io/badge/License-Proprietary-yellow?style=for-the-badge" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Domain-Intel-00f0ff?style=flat-square" />
  <img src="https://img.shields.io/badge/IP-Lookup-ff00ff?style=flat-square" />
  <img src="https://img.shields.io/badge/Email-Analysis-00ff88?style=flat-square" />
  <img src="https://img.shields.io/badge/Username-Search-ffaa00?style=flat-square" />
</p>

<h3 align="center">🔍 Advanced Open Source Intelligence Framework 🔍</h3>

<p align="center">
  <a href="https://abushalem.site">🌐 Website</a> •
  <a href="https://github.com/MD-HACKER07">💻 GitHub</a>
</p>

---

## ⚖️ COPYRIGHT

```
╔══════════════════════════════════════════════════════════════════════════════╗
║                                                                              ║
║   ███╗   ███╗██████╗ ██╗███╗   ██╗████████╗███████╗██╗                       ║
║   ████╗ ████║██╔══██╗██║████╗  ██║╚══██╔══╝██╔════╝██║                       ║
║   ██╔████╔██║██║  ██║██║██╔██╗ ██║   ██║   █████╗  ██║                       ║
║   ██║╚██╔╝██║██║  ██║██║██║╚██╗██║   ██║   ██╔══╝  ██║                       ║
║   ██║ ╚═╝ ██║██████╔╝██║██║ ╚████║   ██║   ███████╗███████╗                  ║
║   ╚═╝     ╚═╝╚═════╝ ╚═╝╚═╝  ╚═══╝   ╚═╝   ╚══════╝╚══════╝                  ║
║                                                                              ║
║              MDIntel - OSINT Framework v1.0                                  ║
║              Copyright © 2026 MD ABU SHALEM ALAM                             ║
║              https://abushalem.site                                          ║
║                                                                              ║
║              ALL RIGHTS RESERVED - EDUCATIONAL USE ONLY                      ║
║                                                                              ║
╚══════════════════════════════════════════════════════════════════════════════╝
```

---

## 🌟 Overview

**MDIntel** is a powerful Open Source Intelligence (OSINT) framework designed for cybersecurity professionals, penetration testers, and researchers. It provides comprehensive intelligence gathering capabilities across multiple data types including domains, IP addresses, emails, usernames, URLs, and hashes.

---

## ✨ Features

<table>
<tr>
<td width="50%">

### 🌐 Domain Intelligence
- DNS record enumeration (A, AAAA, MX, NS, TXT, CNAME)
- WHOIS lookup (registrar, dates, contacts)
- SSL certificate analysis
- Subdomain enumeration (60+ common subdomains)
- Technology detection (CMS, frameworks, analytics)

</td>
<td width="50%">

### 🖥️ IP Intelligence
- Geolocation (country, city, coordinates)
- ASN and ISP information
- Reverse DNS lookup
- Port scanning (20 common ports)
- Proxy/VPN/Tor detection

</td>
</tr>
<tr>
<td width="50%">

### 📧 Email Intelligence
- Format validation
- MX record verification
- Disposable email detection
- Free provider identification
- Social profile discovery
- Related domain search

</td>
<td width="50%">

### 👤 Username Search
- 30+ social platforms
- GitHub, Twitter, Instagram, Reddit
- TikTok, YouTube, LinkedIn
- Steam, PlayStation, Xbox
- Behance, Dribbble, DevTo
- And many more...

</td>
</tr>
<tr>
<td width="50%">

### 🔗 URL Analysis
- URL parsing and validation
- Redirect chain following
- URL shortener detection
- SSL verification
- Threat indicator detection
- Phishing pattern recognition

</td>
<td width="50%">

### 🔐 Hash Intelligence
- MD5, SHA1, SHA256, SHA512
- Hash type detection
- Hash calculation
- File hash generation
- Malware database lookup

</td>
</tr>
</table>

---

## 🚀 Quick Start

```bash
# Clone repository
git clone https://github.com/MD-HACKER07/MDIntel.git
cd MDIntel

# Install dependencies
pip install -r requirements.txt

# Run CLI
python md_intel.py

# Run Web Interface
python web_app.py
# Open http://localhost:5002
```

---

## 📁 Structure

```
MDIntel/
├── md_intel.py           # Core OSINT engine (1200+ lines)
├── web_app.py            # Flask web server
├── templates/
│   └── index.html        # Web interface
├── requirements.txt      # Dependencies
├── LICENSE               # Proprietary license
└── README.md             # Documentation
```

---

## 🔧 API Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/investigate` | POST | Universal investigation |
| `/api/domain/<domain>` | GET | Domain intelligence |
| `/api/ip/<ip>` | GET | IP intelligence |
| `/api/email/<email>` | GET | Email intelligence |
| `/api/username/<username>` | GET | Username search |
| `/api/url` | POST | URL analysis |
| `/api/hash` | POST | Hash lookup |
| `/api/hash/calculate` | POST | Calculate hashes |
| `/api/history` | GET | Search history |
| `/api/stats` | GET | Statistics |

---

## 🎯 Supported Platforms (Username Search)

GitHub, Twitter, Instagram, Reddit, TikTok, YouTube, LinkedIn, Pinterest, Tumblr, Medium, Dev.to, HackerNews, Keybase, Telegram, Twitch, SoundCloud, Spotify, Steam, Xbox, PlayStation, Patreon, Fiverr, Upwork, Behance, Dribbble, Flickr, Vimeo, Quora, StackOverflow, GitLab, Bitbucket, NPM, PyPI, DockerHub

---

## ⚠️ Disclaimer

This tool is for **EDUCATIONAL AND AUTHORIZED USE ONLY**.

- ✅ Use for security research
- ✅ Use with proper authorization
- ✅ Use for penetration testing (with permission)
- ❌ Do NOT use for stalking or harassment
- ❌ Do NOT use for illegal activities
- ❌ Do NOT violate privacy laws

**Always obtain proper authorization before investigating any target.**

---

## 👨‍💻 Author

<p align="center">
  <b>MD ABU SHALEM ALAM</b><br>
  Cybersecurity Researcher & Developer<br><br>
  🌐 <a href="https://abushalem.site">abushalem.site</a><br>
  💻 <a href="https://github.com/MD-HACKER07">github.com/MD-HACKER07</a>
</p>

---

<p align="center">
  <b>🔍 MDIntel - Intelligence at Your Fingertips 🔍</b>
</p>

<p align="center">
  <i>© 2026 MD ABU SHALEM ALAM | https://abushalem.site | All Rights Reserved</i>
</p>
