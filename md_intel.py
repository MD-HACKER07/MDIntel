"""
╔══════════════════════════════════════════════════════════════════════════════════════════════╗
║                                                                                              ║
║   ███╗   ███╗██████╗ ██╗███╗   ██╗████████╗███████╗██╗         ██████╗ ██████╗  ██████╗      ║
║   ████╗ ████║██╔══██╗██║████╗  ██║╚══██╔══╝██╔════╝██║         ██╔══██╗██╔══██╗██╔═══██╗     ║
║   ██╔████╔██║██║  ██║██║██╔██╗ ██║   ██║   █████╗  ██║         ██████╔╝██████╔╝██║   ██║     ║
║   ██║╚██╔╝██║██║  ██║██║██║╚██╗██║   ██║   ██╔══╝  ██║         ██╔═══╝ ██╔══██╗██║   ██║     ║
║   ██║ ╚═╝ ██║██████╔╝██║██║ ╚████║   ██║   ███████╗███████╗    ██║     ██║  ██║╚██████╔╝     ║
║   ╚═╝     ╚═╝╚═════╝ ╚═╝╚═╝  ╚═══╝   ╚═╝   ╚══════╝╚══════╝    ╚═╝     ╚═╝  ╚═╝ ╚═════╝      ║
║                                                                                              ║
║                    MDIntel PRO - Advanced OSINT Framework v2.0                               ║
║                    The Most Powerful Intelligence Gathering Tool                             ║
║                                                                                              ║
║   ════════════════════════════════════════════════════════════════════════════════════════   ║
║                                                                                              ║
║   Copyright © 2026 MD ABU SHALEM ALAM                                                        ║
║   Website: https://abushalem.site                                                            ║
║   GitHub: https://github.com/MD-HACKER07                                                     ║
║                                                                                              ║
║   ALL RIGHTS RESERVED - UNAUTHORIZED COPYING PROHIBITED                                      ║
║   FOR EDUCATIONAL AND AUTHORIZED SECURITY RESEARCH ONLY                                      ║
║                                                                                              ║
╚══════════════════════════════════════════════════════════════════════════════════════════════╝

FEATURES:
=========
🌐 Domain Intelligence      - DNS, WHOIS, SSL, Subdomains, Technologies, WAF Detection
🖥️  IP Intelligence         - Geolocation, ASN, Ports, Reverse DNS, Proxy/VPN/Tor Detection
📧 Email Intelligence       - Validation, MX, Breaches, Social Profiles, Disposable Detection
👤 Username Search          - 50+ Social Platforms, Deep Profile Analysis
📱 Phone Intelligence       - Country Detection, Carrier Lookup, Line Type
🔗 URL Analysis             - Redirects, Threats, Phishing Detection, SSL Verification
🔐 Hash Intelligence        - MD5/SHA/BLAKE2, Malware Lookup, VirusTotal Integration
🖼️  Image OSINT             - EXIF Extraction, GPS Coordinates, Camera Info
📄 Document Intelligence    - PDF/Office Metadata, Hidden Data Extraction
💰 Crypto Tracing           - Bitcoin/Ethereum Address Analysis, Transaction History
🌑 Dark Web Monitoring      - Tor Detection, .onion Analysis, Leak Monitoring
🛡️  Threat Intelligence     - IOC Detection, Malware Analysis, Reputation Check
🔍 Network Recon            - Port Scanning, Service Detection, Banner Grabbing
📊 Real-time Monitoring     - Continuous Surveillance, Alert System
📋 Report Generation        - PDF/HTML/JSON Professional Reports
"""

__author__ = "MD ABU SHALEM ALAM"
__website__ = "https://abushalem.site"
__github__ = "https://github.com/MD-HACKER07"
__version__ = "2.0.0"
__codename__ = "PHANTOM"

import os
import sys
import re
import json
import time
import socket
import hashlib
import logging
import sqlite3
import threading
import urllib.parse
import base64
import struct
import binascii
import mimetypes
import tempfile
import shutil
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Any, Set, Union, Callable
from dataclasses import dataclass, asdict, field
from collections import defaultdict, Counter
from enum import Enum, auto
from concurrent.futures import ThreadPoolExecutor, as_completed
from functools import lru_cache
from io import BytesIO
import ipaddress
import ssl
import uuid
import platform
import subprocess

# HTTP requests
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

# DNS
try:
    import dns.resolver
    import dns.reversename
    import dns.zone
    HAS_DNS = True
except ImportError:
    HAS_DNS = False

# WHOIS
try:
    import whois
    HAS_WHOIS = True
except ImportError:
    HAS_WHOIS = False

# Image processing
try:
    from PIL import Image
    from PIL.ExifTags import TAGS, GPSTAGS
    HAS_PIL = True
except ImportError:
    HAS_PIL = False

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - [%(levelname)s] - %(message)s',
    handlers=[logging.FileHandler('mdintel.log', encoding='utf-8'), logging.StreamHandler()]
)
logger = logging.getLogger('MDIntel')

# ═══════════════════════════════════════════════════════════════════════════════
# CONSTANTS & CONFIGURATIONS
# ═══════════════════════════════════════════════════════════════════════════════

BANNER = """
\033[96m
╔══════════════════════════════════════════════════════════════════════════════════════════════╗
║                                                                                              ║
║   ███╗   ███╗██████╗ ██╗███╗   ██╗████████╗███████╗██╗         ██████╗ ██████╗  ██████╗      ║
║   ████╗ ████║██╔══██╗██║████╗  ██║╚══██╔══╝██╔════╝██║         ██╔══██╗██╔══██╗██╔═══██╗     ║
║   ██╔████╔██║██║  ██║██║██╔██╗ ██║   ██║   █████╗  ██║         ██████╔╝██████╔╝██║   ██║     ║
║   ██║╚██╔╝██║██║  ██║██║██║╚██╗██║   ██║   ██╔══╝  ██║         ██╔═══╝ ██╔══██╗██║   ██║     ║
║   ██║ ╚═╝ ██║██████╔╝██║██║ ╚████║   ██║   ███████╗███████╗    ██║     ██║  ██║╚██████╔╝     ║
║   ╚═╝     ╚═╝╚═════╝ ╚═╝╚═╝  ╚═══╝   ╚═╝   ╚══════╝╚══════╝    ╚═╝     ╚═╝  ╚═╝ ╚═════╝      ║
║                                                                                              ║
║\033[93m                    ⚡ MDIntel PRO v2.0 - CODENAME: PHANTOM ⚡                            \033[96m║
║\033[92m                    The Most Powerful OSINT Framework Ever Made                           \033[96m║
║                                                                                              ║
║\033[95m   Copyright © 2026 MD ABU SHALEM ALAM | https://abushalem.site | @MD-HACKER07            \033[96m║
║                                                                                              ║
╚══════════════════════════════════════════════════════════════════════════════════════════════╝
\033[0m"""


class IntelType(Enum):
    """Intelligence data types"""
    DOMAIN = "DOMAIN"
    IP_ADDRESS = "IP_ADDRESS"
    EMAIL = "EMAIL"
    USERNAME = "USERNAME"
    PHONE = "PHONE"
    HASH = "HASH"
    URL = "URL"
    PERSON = "PERSON"
    COMPANY = "COMPANY"
    IMAGE = "IMAGE"
    DOCUMENT = "DOCUMENT"
    CRYPTO_ADDRESS = "CRYPTO_ADDRESS"
    MAC_ADDRESS = "MAC_ADDRESS"
    SSL_CERT = "SSL_CERT"
    ASN = "ASN"
    CVE = "CVE"


class ThreatLevel(Enum):
    """Threat assessment levels"""
    UNKNOWN = "UNKNOWN"
    SAFE = "SAFE"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"
    MALICIOUS = "MALICIOUS"


class ScanIntensity(Enum):
    """Scan intensity levels"""
    PASSIVE = "PASSIVE"      # No active probing
    LIGHT = "LIGHT"          # Basic checks
    NORMAL = "NORMAL"        # Standard scan
    AGGRESSIVE = "AGGRESSIVE" # Deep scan
    STEALTH = "STEALTH"      # Slow, evasive


# ═══════════════════════════════════════════════════════════════════════════════
# DATA CLASSES
# ═══════════════════════════════════════════════════════════════════════════════

@dataclass
class IntelResult:
    """Intelligence gathering result"""
    query: str
    intel_type: IntelType
    timestamp: float
    data: Dict[str, Any]
    sources: List[str]
    threat_level: ThreatLevel = ThreatLevel.UNKNOWN
    confidence: float = 0.0
    related_entities: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    risk_score: int = 0
    recommendations: List[str] = field(default_factory=list)


@dataclass
class DomainInfo:
    """Domain intelligence data"""
    domain: str
    registrar: Optional[str] = None
    creation_date: Optional[str] = None
    expiration_date: Optional[str] = None
    updated_date: Optional[str] = None
    name_servers: List[str] = field(default_factory=list)
    dns_records: Dict[str, List[str]] = field(default_factory=dict)
    ip_addresses: List[str] = field(default_factory=list)
    ipv6_addresses: List[str] = field(default_factory=list)
    mx_records: List[str] = field(default_factory=list)
    txt_records: List[str] = field(default_factory=list)
    subdomains: List[str] = field(default_factory=list)
    technologies: List[str] = field(default_factory=list)
    ssl_info: Dict[str, Any] = field(default_factory=dict)
    waf_detected: Optional[str] = None
    cdn_detected: Optional[str] = None
    hosting_provider: Optional[str] = None
    cms_detected: Optional[str] = None
    frameworks: List[str] = field(default_factory=list)
    security_headers: Dict[str, str] = field(default_factory=dict)
    robots_txt: Optional[str] = None
    sitemap_urls: List[str] = field(default_factory=list)
    open_ports: List[int] = field(default_factory=list)
    whois_raw: Optional[str] = None
    age_days: int = 0
    reputation_score: int = 0


@dataclass
class IPInfo:
    """IP address intelligence data"""
    ip: str
    version: int = 4
    is_private: bool = False
    is_reserved: bool = False
    is_multicast: bool = False
    is_loopback: bool = False
    hostname: Optional[str] = None
    asn: Optional[str] = None
    asn_name: Optional[str] = None
    org: Optional[str] = None
    isp: Optional[str] = None
    country: Optional[str] = None
    country_code: Optional[str] = None
    city: Optional[str] = None
    region: Optional[str] = None
    postal_code: Optional[str] = None
    timezone: Optional[str] = None
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    accuracy_radius: Optional[int] = None
    open_ports: List[Dict] = field(default_factory=list)
    services: List[Dict] = field(default_factory=list)
    reverse_dns: Optional[str] = None
    ptr_records: List[str] = field(default_factory=list)
    is_proxy: bool = False
    is_vpn: bool = False
    is_tor: bool = False
    is_datacenter: bool = False
    is_crawler: bool = False
    is_mobile: bool = False
    abuse_contacts: List[str] = field(default_factory=list)
    blacklists: List[str] = field(default_factory=list)
    reputation_score: int = 0
    threat_types: List[str] = field(default_factory=list)


@dataclass
class EmailInfo:
    """Email intelligence data"""
    email: str
    is_valid_format: bool = False
    is_valid_syntax: bool = False
    domain: Optional[str] = None
    username: Optional[str] = None
    mx_exists: bool = False
    mx_records: List[str] = field(default_factory=list)
    is_disposable: bool = False
    is_free_provider: bool = False
    is_role_account: bool = False
    is_catchall: bool = False
    smtp_check: bool = False
    breaches: List[Dict] = field(default_factory=list)
    breach_count: int = 0
    first_breach_date: Optional[str] = None
    social_profiles: List[Dict] = field(default_factory=list)
    related_emails: List[str] = field(default_factory=list)
    related_domains: List[str] = field(default_factory=list)
    gravatar_url: Optional[str] = None
    reputation_score: int = 0
    deliverability: str = "unknown"


@dataclass
class ImageInfo:
    """Image OSINT data"""
    filepath: str
    filename: str
    format: Optional[str] = None
    mode: Optional[str] = None
    width: int = 0
    height: int = 0
    file_size: int = 0
    exif_data: Dict[str, Any] = field(default_factory=dict)
    gps_coordinates: Optional[Dict] = None
    camera_make: Optional[str] = None
    camera_model: Optional[str] = None
    software: Optional[str] = None
    datetime_original: Optional[str] = None
    datetime_digitized: Optional[str] = None
    orientation: Optional[int] = None
    flash_used: bool = False
    focal_length: Optional[str] = None
    exposure_time: Optional[str] = None
    aperture: Optional[str] = None
    iso: Optional[int] = None
    hashes: Dict[str, str] = field(default_factory=dict)
    hidden_data: List[str] = field(default_factory=list)
    steganography_detected: bool = False


@dataclass
class CryptoAddressInfo:
    """Cryptocurrency address intelligence"""
    address: str
    currency: str = "unknown"
    is_valid: bool = False
    balance: Optional[float] = None
    total_received: Optional[float] = None
    total_sent: Optional[float] = None
    transaction_count: int = 0
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None
    is_exchange: bool = False
    is_mixer: bool = False
    is_gambling: bool = False
    is_scam: bool = False
    labels: List[str] = field(default_factory=list)
    risk_score: int = 0
    related_addresses: List[str] = field(default_factory=list)


# ═══════════════════════════════════════════════════════════════════════════════
# HTTP CLIENT - Advanced Request Handler
# ═══════════════════════════════════════════════════════════════════════════════

class HTTPClient:
    """Advanced HTTP client with retry logic, proxy support, and rate limiting"""
    
    USER_AGENTS = [
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
        'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0',
        'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
        'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1',
    ]
    
    def __init__(self, timeout: int = 15, retries: int = 3, proxy: str = None, 
                 rate_limit: float = 0.5, rotate_ua: bool = True):
        self.timeout = timeout
        self.proxy = proxy
        self.rate_limit = rate_limit
        self.rotate_ua = rotate_ua
        self.last_request_time = 0
        self.request_count = 0
        
        self.session = requests.Session()
        
        # Configure retry strategy
        retry_strategy = Retry(
            total=retries,
            backoff_factor=1,
            status_forcelist=[429, 500, 502, 503, 504],
            allowed_methods=["HEAD", "GET", "POST", "PUT", "DELETE", "OPTIONS"]
        )
        adapter = HTTPAdapter(max_retries=retry_strategy, pool_connections=100, pool_maxsize=100)
        self.session.mount("http://", adapter)
        self.session.mount("https://", adapter)
        
        if proxy:
            self.session.proxies = {'http': proxy, 'https': proxy}
    
    def _get_headers(self, custom_headers: Dict = None) -> Dict:
        """Get request headers with optional UA rotation"""
        import random
        headers = {
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8',
            'Accept-Language': 'en-US,en;q=0.9',
            'Accept-Encoding': 'gzip, deflate, br',
            'Connection': 'keep-alive',
            'Upgrade-Insecure-Requests': '1',
        }
        
        if self.rotate_ua:
            headers['User-Agent'] = random.choice(self.USER_AGENTS)
        else:
            headers['User-Agent'] = self.USER_AGENTS[0]
        
        if custom_headers:
            headers.update(custom_headers)
        
        return headers
    
    def _rate_limit_wait(self):
        """Implement rate limiting"""
        if self.rate_limit > 0:
            elapsed = time.time() - self.last_request_time
            if elapsed < self.rate_limit:
                time.sleep(self.rate_limit - elapsed)
        self.last_request_time = time.time()
        self.request_count += 1
    
    def get(self, url: str, params: Dict = None, headers: Dict = None, 
            allow_redirects: bool = True, verify: bool = True) -> Optional[requests.Response]:
        """Make GET request"""
        self._rate_limit_wait()
        try:
            resp = self.session.get(
                url, params=params, headers=self._get_headers(headers),
                timeout=self.timeout, allow_redirects=allow_redirects, verify=verify
            )
            return resp
        except Exception as e:
            logger.debug(f"GET request failed for {url}: {e}")
            return None
    
    def post(self, url: str, data: Dict = None, json_data: Dict = None, 
             headers: Dict = None, verify: bool = True) -> Optional[requests.Response]:
        """Make POST request"""
        self._rate_limit_wait()
        try:
            resp = self.session.post(
                url, data=data, json=json_data, headers=self._get_headers(headers),
                timeout=self.timeout, verify=verify
            )
            return resp
        except Exception as e:
            logger.debug(f"POST request failed for {url}: {e}")
            return None
    
    def head(self, url: str, headers: Dict = None, allow_redirects: bool = False) -> Optional[requests.Response]:
        """Make HEAD request"""
        self._rate_limit_wait()
        try:
            resp = self.session.head(
                url, headers=self._get_headers(headers),
                timeout=self.timeout, allow_redirects=allow_redirects
            )
            return resp
        except Exception as e:
            logger.debug(f"HEAD request failed for {url}: {e}")
            return None
    
    def get_json(self, url: str, params: Dict = None, headers: Dict = None) -> Optional[Dict]:
        """Get JSON response"""
        resp = self.get(url, params=params, headers=headers)
        if resp and resp.status_code == 200:
            try:
                return resp.json()
            except:
                pass
        return None
    
    def download_file(self, url: str, filepath: str) -> bool:
        """Download file from URL"""
        try:
            resp = self.get(url, allow_redirects=True)
            if resp and resp.status_code == 200:
                with open(filepath, 'wb') as f:
                    f.write(resp.content)
                return True
        except Exception as e:
            logger.error(f"Download failed: {e}")
        return False


# ═══════════════════════════════════════════════════════════════════════════════
# VALIDATORS - Advanced Input Validation
# ═══════════════════════════════════════════════════════════════════════════════

class Validators:
    """Advanced input validation utilities"""
    
    EMAIL_REGEX = re.compile(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$')
    DOMAIN_REGEX = re.compile(r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$')
    URL_REGEX = re.compile(r'^https?://(?:[-\w.]|(?:%[\da-fA-F]{2}))+')
    PHONE_REGEX = re.compile(r'^\+?[1-9]\d{1,14}$')
    MD5_REGEX = re.compile(r'^[a-fA-F0-9]{32}$')
    SHA1_REGEX = re.compile(r'^[a-fA-F0-9]{40}$')
    SHA256_REGEX = re.compile(r'^[a-fA-F0-9]{64}$')
    SHA512_REGEX = re.compile(r'^[a-fA-F0-9]{128}$')
    MAC_REGEX = re.compile(r'^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$')
    CVE_REGEX = re.compile(r'^CVE-\d{4}-\d{4,}$', re.IGNORECASE)
    
    # Cryptocurrency patterns
    BTC_REGEX = re.compile(r'^(bc1|[13])[a-zA-HJ-NP-Z0-9]{25,62}$')
    ETH_REGEX = re.compile(r'^0x[a-fA-F0-9]{40}$')
    
    @staticmethod
    def is_valid_email(email: str) -> bool:
        return bool(Validators.EMAIL_REGEX.match(email))
    
    @staticmethod
    def is_valid_domain(domain: str) -> bool:
        return bool(Validators.DOMAIN_REGEX.match(domain))
    
    @staticmethod
    def is_valid_ip(ip: str) -> bool:
        try:
            ipaddress.ip_address(ip)
            return True
        except ValueError:
            return False
    
    @staticmethod
    def is_valid_ipv4(ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
            return addr.version == 4
        except ValueError:
            return False
    
    @staticmethod
    def is_valid_ipv6(ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
            return addr.version == 6
        except ValueError:
            return False
    
    @staticmethod
    def is_private_ip(ip: str) -> bool:
        try:
            return ipaddress.ip_address(ip).is_private
        except ValueError:
            return False
    
    @staticmethod
    def is_valid_url(url: str) -> bool:
        return bool(Validators.URL_REGEX.match(url))
    
    @staticmethod
    def is_valid_phone(phone: str) -> bool:
        cleaned = re.sub(r'[\s\-\(\)]', '', phone)
        return bool(Validators.PHONE_REGEX.match(cleaned))
    
    @staticmethod
    def is_valid_mac(mac: str) -> bool:
        return bool(Validators.MAC_REGEX.match(mac))
    
    @staticmethod
    def is_valid_cve(cve: str) -> bool:
        return bool(Validators.CVE_REGEX.match(cve))
    
    @staticmethod
    def is_valid_btc_address(address: str) -> bool:
        return bool(Validators.BTC_REGEX.match(address))
    
    @staticmethod
    def is_valid_eth_address(address: str) -> bool:
        return bool(Validators.ETH_REGEX.match(address))
    
    @staticmethod
    def is_valid_hash(hash_str: str) -> Tuple[bool, str]:
        """Check if string is a valid hash and return type"""
        if Validators.MD5_REGEX.match(hash_str):
            return True, "MD5"
        elif Validators.SHA1_REGEX.match(hash_str):
            return True, "SHA1"
        elif Validators.SHA256_REGEX.match(hash_str):
            return True, "SHA256"
        elif Validators.SHA512_REGEX.match(hash_str):
            return True, "SHA512"
        return False, "UNKNOWN"
    
    @staticmethod
    def detect_intel_type(query: str) -> IntelType:
        """Auto-detect intelligence type from query"""
        query = query.strip()
        
        # Check for specific patterns first
        if Validators.is_valid_email(query):
            return IntelType.EMAIL
        elif Validators.is_valid_ip(query):
            return IntelType.IP_ADDRESS
        elif Validators.is_valid_url(query):
            return IntelType.URL
        elif Validators.is_valid_btc_address(query) or Validators.is_valid_eth_address(query):
            return IntelType.CRYPTO_ADDRESS
        elif Validators.is_valid_mac(query):
            return IntelType.MAC_ADDRESS
        elif Validators.is_valid_cve(query):
            return IntelType.CVE
        elif Validators.is_valid_hash(query)[0]:
            return IntelType.HASH
        elif Validators.is_valid_domain(query):
            return IntelType.DOMAIN
        elif Validators.is_valid_phone(query):
            return IntelType.PHONE
        elif query.lower().startswith('as') and query[2:].isdigit():
            return IntelType.ASN
        elif os.path.isfile(query):
            ext = os.path.splitext(query)[1].lower()
            if ext in ['.jpg', '.jpeg', '.png', '.gif', '.bmp', '.tiff', '.webp']:
                return IntelType.IMAGE
            elif ext in ['.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx']:
                return IntelType.DOCUMENT
        elif '@' not in query and '.' not in query and len(query) < 50:
            return IntelType.USERNAME
        
        return IntelType.PERSON


# ═══════════════════════════════════════════════════════════════════════════════
# DOMAIN INTELLIGENCE - Advanced Domain Analysis
# ═══════════════════════════════════════════════════════════════════════════════

class DomainIntel:
    """Advanced domain intelligence gathering"""
    
    COMMON_SUBDOMAINS = [
        'www', 'mail', 'ftp', 'smtp', 'pop', 'pop3', 'imap', 'webmail', 'email',
        'admin', 'administrator', 'portal', 'api', 'api2', 'api3', 'dev', 'development',
        'staging', 'stage', 'test', 'testing', 'beta', 'alpha', 'demo', 'sandbox',
        'blog', 'shop', 'store', 'ecommerce', 'cart', 'checkout', 'pay', 'payment',
        'app', 'apps', 'mobile', 'm', 'cdn', 'cdn1', 'cdn2', 'static', 'assets',
        'img', 'images', 'media', 'video', 'videos', 'files', 'download', 'downloads',
        'vpn', 'remote', 'gateway', 'gw', 'proxy', 'ns', 'ns1', 'ns2', 'ns3', 'dns',
        'mx', 'mx1', 'mx2', 'mx3', 'smtp1', 'smtp2', 'secure', 'ssl', 'login', 'auth',
        'sso', 'id', 'identity', 'account', 'accounts', 'my', 'dashboard', 'panel',
        'cpanel', 'whm', 'plesk', 'webmin', 'phpmyadmin', 'mysql', 'db', 'database',
        'sql', 'postgres', 'mongo', 'redis', 'elastic', 'kibana', 'grafana',
        'backup', 'bak', 'old', 'new', 'v1', 'v2', 'v3', 'legacy', 'archive',
        'support', 'help', 'helpdesk', 'ticket', 'tickets', 'docs', 'documentation',
        'wiki', 'forum', 'forums', 'community', 'chat', 'irc', 'slack', 'discord',
        'git', 'gitlab', 'github', 'bitbucket', 'svn', 'repo', 'repository',
        'jenkins', 'ci', 'cd', 'build', 'deploy', 'kubernetes', 'k8s', 'docker',
        'aws', 'azure', 'gcp', 'cloud', 's3', 'storage', 'bucket',
        'internal', 'intranet', 'extranet', 'corp', 'corporate', 'office',
        'hr', 'crm', 'erp', 'sales', 'marketing', 'analytics', 'tracking',
        'status', 'health', 'monitor', 'monitoring', 'metrics', 'logs',
        'autodiscover', 'autoconfig', 'exchange', 'owa', 'outlook', 'calendar',
        'meet', 'meeting', 'conference', 'webinar', 'zoom', 'teams',
        'news', 'press', 'investor', 'investors', 'ir', 'careers', 'jobs',
    ]
    
    WAF_SIGNATURES = {
        'Cloudflare': ['cloudflare', 'cf-ray', '__cfduid'],
        'AWS WAF': ['awswaf', 'x-amzn-requestid'],
        'Akamai': ['akamai', 'x-akamai'],
        'Imperva': ['incapsula', 'visid_incap'],
        'Sucuri': ['sucuri', 'x-sucuri'],
        'F5 BIG-IP': ['bigip', 'f5'],
        'Barracuda': ['barracuda', 'barra_counter'],
        'Fortinet': ['fortigate', 'fortiwafs'],
        'ModSecurity': ['mod_security', 'modsecurity'],
    }
    
    CDN_SIGNATURES = {
        'Cloudflare': ['cloudflare'],
        'Akamai': ['akamai', 'akamaitechnologies'],
        'Fastly': ['fastly'],
        'CloudFront': ['cloudfront', 'amazonaws'],
        'MaxCDN': ['maxcdn', 'stackpath'],
        'KeyCDN': ['keycdn'],
        'Bunny CDN': ['bunnycdn', 'b-cdn'],
        'Google Cloud CDN': ['google', 'gstatic'],
        'Azure CDN': ['azureedge', 'azure'],
    }
    
    def __init__(self, http_client: HTTPClient):
        self.http = http_client
    
    def gather(self, domain: str, intensity: ScanIntensity = ScanIntensity.NORMAL) -> DomainInfo:
        """Gather comprehensive domain intelligence"""
        info = DomainInfo(domain=domain)
        
        # DNS Records
        info.dns_records = self._get_dns_records(domain)
        info.ip_addresses = info.dns_records.get('A', [])
        info.ipv6_addresses = info.dns_records.get('AAAA', [])
        info.mx_records = info.dns_records.get('MX', [])
        info.txt_records = info.dns_records.get('TXT', [])
        info.name_servers = info.dns_records.get('NS', [])
        
        # WHOIS
        whois_data = self._get_whois(domain)
        if whois_data:
            info.registrar = whois_data.get('registrar')
            info.creation_date = whois_data.get('creation_date')
            info.expiration_date = whois_data.get('expiration_date')
            info.updated_date = whois_data.get('updated_date')
            info.whois_raw = whois_data.get('raw')
            
            # Calculate domain age
            if info.creation_date:
                try:
                    created = datetime.strptime(str(info.creation_date)[:10], '%Y-%m-%d')
                    info.age_days = (datetime.now() - created).days
                except:
                    pass
        
        # SSL Certificate
        info.ssl_info = self._get_ssl_info(domain)
        
        # HTTP Analysis
        http_info = self._analyze_http(domain)
        info.technologies = http_info.get('technologies', [])
        info.waf_detected = http_info.get('waf')
        info.cdn_detected = http_info.get('cdn')
        info.cms_detected = http_info.get('cms')
        info.frameworks = http_info.get('frameworks', [])
        info.security_headers = http_info.get('security_headers', {})
        info.hosting_provider = http_info.get('hosting')
        
        # Subdomain enumeration (if not passive)
        if intensity != ScanIntensity.PASSIVE:
            info.subdomains = self._enumerate_subdomains(domain)
        
        # Robots.txt and Sitemap
        info.robots_txt = self._get_robots_txt(domain)
        info.sitemap_urls = self._get_sitemap_urls(domain)
        
        # Port scan (if aggressive)
        if intensity == ScanIntensity.AGGRESSIVE:
            if info.ip_addresses:
                from concurrent.futures import ThreadPoolExecutor
                ports = self._scan_ports(info.ip_addresses[0])
                info.open_ports = ports
        
        # Calculate reputation score
        info.reputation_score = self._calculate_reputation(info)
        
        logger.info(f"Domain intel gathered for {domain}")
        return info
    
    def _get_dns_records(self, domain: str) -> Dict[str, List[str]]:
        """Get comprehensive DNS records"""
        records = {}
        record_types = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'SOA', 'CAA', 'SRV', 'PTR']
        
        if not HAS_DNS:
            try:
                ips = socket.gethostbyname_ex(domain)[2]
                records['A'] = ips
            except:
                pass
            return records
        
        resolver = dns.resolver.Resolver()
        resolver.timeout = 5
        resolver.lifetime = 10
        
        for rtype in record_types:
            try:
                answers = resolver.resolve(domain, rtype)
                records[rtype] = []
                for rdata in answers:
                    if rtype == 'MX':
                        records[rtype].append(f"{rdata.preference} {rdata.exchange}")
                    elif rtype == 'SOA':
                        records[rtype].append(f"{rdata.mname} {rdata.rname}")
                    elif rtype == 'SRV':
                        records[rtype].append(f"{rdata.priority} {rdata.weight} {rdata.port} {rdata.target}")
                    else:
                        records[rtype].append(str(rdata))
            except:
                pass
        
        return records
    
    def _get_whois(self, domain: str) -> Optional[Dict]:
        """Get WHOIS information"""
        if not HAS_WHOIS:
            return None
        
        try:
            w = whois.whois(domain)
            return {
                'registrar': w.registrar,
                'creation_date': str(w.creation_date[0] if isinstance(w.creation_date, list) else w.creation_date) if w.creation_date else None,
                'expiration_date': str(w.expiration_date[0] if isinstance(w.expiration_date, list) else w.expiration_date) if w.expiration_date else None,
                'updated_date': str(w.updated_date[0] if isinstance(w.updated_date, list) else w.updated_date) if w.updated_date else None,
                'name_servers': list(w.name_servers) if w.name_servers else [],
                'status': list(w.status) if w.status else [],
                'emails': list(w.emails) if w.emails else [],
                'org': w.org,
                'country': w.country,
                'state': w.state,
                'city': w.city,
                'raw': str(w)
            }
        except Exception as e:
            logger.debug(f"WHOIS lookup failed for {domain}: {e}")
            return None
    
    def _get_ssl_info(self, domain: str, port: int = 443) -> Dict:
        """Get detailed SSL certificate information"""
        try:
            context = ssl.create_default_context()
            with socket.create_connection((domain, port), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=domain) as ssock:
                    cert = ssock.getpeercert()
                    cipher = ssock.cipher()
                    version = ssock.version()
                    
                    # Parse certificate
                    subject = dict(x[0] for x in cert.get('subject', []))
                    issuer = dict(x[0] for x in cert.get('issuer', []))
                    
                    # Calculate days until expiry
                    not_after = cert.get('notAfter')
                    days_until_expiry = None
                    if not_after:
                        try:
                            expiry = datetime.strptime(not_after, '%b %d %H:%M:%S %Y %Z')
                            days_until_expiry = (expiry - datetime.now()).days
                        except:
                            pass
                    
                    return {
                        'valid': True,
                        'subject': subject,
                        'issuer': issuer,
                        'issuer_org': issuer.get('organizationName', 'Unknown'),
                        'version': cert.get('version'),
                        'serial_number': cert.get('serialNumber'),
                        'not_before': cert.get('notBefore'),
                        'not_after': cert.get('notAfter'),
                        'days_until_expiry': days_until_expiry,
                        'san': [x[1] for x in cert.get('subjectAltName', [])],
                        'cipher_suite': cipher[0] if cipher else None,
                        'cipher_bits': cipher[2] if cipher else None,
                        'tls_version': version,
                        'ocsp': cert.get('OCSP', []),
                        'crl': cert.get('crlDistributionPoints', []),
                    }
        except ssl.SSLCertVerificationError as e:
            return {'valid': False, 'error': 'Certificate verification failed', 'details': str(e)}
        except Exception as e:
            return {'valid': False, 'error': str(e)}
    
    def _analyze_http(self, domain: str) -> Dict:
        """Analyze HTTP response for technologies, WAF, CDN"""
        result = {
            'technologies': [],
            'waf': None,
            'cdn': None,
            'cms': None,
            'frameworks': [],
            'security_headers': {},
            'hosting': None
        }
        
        for scheme in ['https', 'http']:
            try:
                url = f"{scheme}://{domain}"
                resp = self.http.get(url)
                if not resp:
                    continue
                
                headers = {k.lower(): v for k, v in resp.headers.items()}
                content = resp.text.lower()
                
                # Server
                if 'server' in headers:
                    result['technologies'].append(f"Server: {headers['server']}")
                
                # X-Powered-By
                if 'x-powered-by' in headers:
                    result['technologies'].append(f"Powered-By: {headers['x-powered-by']}")
                
                # WAF Detection
                for waf_name, signatures in self.WAF_SIGNATURES.items():
                    for sig in signatures:
                        if any(sig in str(v).lower() for v in headers.values()) or sig in content:
                            result['waf'] = waf_name
                            break
                
                # CDN Detection
                for cdn_name, signatures in self.CDN_SIGNATURES.items():
                    for sig in signatures:
                        if any(sig in str(v).lower() for v in headers.values()):
                            result['cdn'] = cdn_name
                            break
                
                # CMS Detection
                cms_patterns = {
                    'WordPress': ['wp-content', 'wp-includes', 'wordpress'],
                    'Drupal': ['drupal', 'sites/default', 'sites/all'],
                    'Joomla': ['joomla', '/components/', '/modules/'],
                    'Magento': ['magento', 'mage/', 'skin/frontend'],
                    'Shopify': ['shopify', 'cdn.shopify'],
                    'Wix': ['wix.com', 'wixstatic'],
                    'Squarespace': ['squarespace', 'sqsp'],
                    'Ghost': ['ghost', 'casper'],
                    'Typo3': ['typo3', 't3lib'],
                    'PrestaShop': ['prestashop', 'presta'],
                }
                for cms, patterns in cms_patterns.items():
                    if any(p in content for p in patterns):
                        result['cms'] = cms
                        break
                
                # Framework Detection
                framework_patterns = {
                    'React': ['react', 'reactdom', '_reactroot'],
                    'Angular': ['ng-app', 'ng-controller', 'angular'],
                    'Vue.js': ['vue', 'v-bind', 'v-model'],
                    'jQuery': ['jquery'],
                    'Bootstrap': ['bootstrap'],
                    'Tailwind': ['tailwind'],
                    'Next.js': ['__next', 'next/'],
                    'Nuxt.js': ['__nuxt', 'nuxt'],
                    'Laravel': ['laravel', 'csrf-token'],
                    'Django': ['csrfmiddlewaretoken', 'django'],
                    'Ruby on Rails': ['rails', 'csrf-param'],
                    'ASP.NET': ['__viewstate', 'asp.net'],
                    'Express': ['x-powered-by: express'],
                }
                for fw, patterns in framework_patterns.items():
                    if any(p in content or p in str(headers).lower() for p in patterns):
                        result['frameworks'].append(fw)
                
                # Security Headers
                security_header_names = [
                    'strict-transport-security', 'content-security-policy',
                    'x-frame-options', 'x-content-type-options', 'x-xss-protection',
                    'referrer-policy', 'permissions-policy', 'cross-origin-opener-policy',
                    'cross-origin-embedder-policy', 'cross-origin-resource-policy'
                ]
                for header in security_header_names:
                    if header in headers:
                        result['security_headers'][header] = headers[header]
                
                break  # Success, no need to try http
                
            except Exception as e:
                logger.debug(f"HTTP analysis failed for {domain}: {e}")
        
        return result
    
    def _enumerate_subdomains(self, domain: str, threads: int = 20) -> List[str]:
        """Enumerate subdomains using multiple methods"""
        found = set()
        
        def check_subdomain(subdomain: str):
            full_domain = f"{subdomain}.{domain}"
            try:
                socket.gethostbyname(full_domain)
                found.add(full_domain)
            except:
                pass
        
        # Brute force common subdomains
        with ThreadPoolExecutor(max_workers=threads) as executor:
            executor.map(check_subdomain, self.COMMON_SUBDOMAINS)
        
        # Certificate Transparency logs
        ct_subdomains = self._get_ct_subdomains(domain)
        found.update(ct_subdomains)
        
        return sorted(list(found))
    
    def _get_ct_subdomains(self, domain: str) -> List[str]:
        """Get subdomains from Certificate Transparency logs"""
        subdomains = []
        try:
            url = f"https://crt.sh/?q=%.{domain}&output=json"
            resp = self.http.get(url)
            if resp and resp.status_code == 200:
                data = resp.json()
                for entry in data:
                    name = entry.get('name_value', '')
                    for sub in name.split('\n'):
                        sub = sub.strip().lower()
                        if sub.endswith(domain) and '*' not in sub:
                            subdomains.append(sub)
        except:
            pass
        return list(set(subdomains))
    
    def _get_robots_txt(self, domain: str) -> Optional[str]:
        """Get robots.txt content"""
        for scheme in ['https', 'http']:
            try:
                resp = self.http.get(f"{scheme}://{domain}/robots.txt")
                if resp and resp.status_code == 200:
                    return resp.text[:5000]  # Limit size
            except:
                pass
        return None
    
    def _get_sitemap_urls(self, domain: str) -> List[str]:
        """Get sitemap URLs"""
        urls = []
        sitemap_locations = [
            '/sitemap.xml', '/sitemap_index.xml', '/sitemap/',
            '/sitemaps/sitemap.xml', '/sitemap1.xml'
        ]
        
        for scheme in ['https', 'http']:
            for loc in sitemap_locations:
                try:
                    resp = self.http.get(f"{scheme}://{domain}{loc}")
                    if resp and resp.status_code == 200:
                        urls.append(f"{scheme}://{domain}{loc}")
                except:
                    pass
            if urls:
                break
        
        return urls
    
    def _scan_ports(self, ip: str, ports: List[int] = None) -> List[int]:
        """Scan common ports"""
        if ports is None:
            ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 993, 995,
                    3306, 3389, 5432, 5900, 6379, 8080, 8443, 27017]
        
        open_ports = []
        
        def check_port(port):
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(1)
                result = sock.connect_ex((ip, port))
                sock.close()
                if result == 0:
                    open_ports.append(port)
            except:
                pass
        
        with ThreadPoolExecutor(max_workers=20) as executor:
            executor.map(check_port, ports)
        
        return sorted(open_ports)
    
    def _calculate_reputation(self, info: DomainInfo) -> int:
        """Calculate domain reputation score (0-100)"""
        score = 50  # Start neutral
        
        # Positive factors
        if info.ssl_info.get('valid'):
            score += 10
        if info.age_days > 365:
            score += 10
        if info.age_days > 1825:  # 5 years
            score += 5
        if info.security_headers:
            score += len(info.security_headers) * 2
        if info.waf_detected:
            score += 5
        
        # Negative factors
        if info.age_days < 30:
            score -= 20
        if not info.ssl_info.get('valid'):
            score -= 15
        if not info.mx_records:
            score -= 5
        
        return max(0, min(100, score))


# ═══════════════════════════════════════════════════════════════════════════════
# IP INTELLIGENCE - Advanced IP Analysis
# ═══════════════════════════════════════════════════════════════════════════════

class IPIntel:
    """Advanced IP address intelligence gathering"""
    
    COMMON_PORTS = {
        21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS',
        80: 'HTTP', 110: 'POP3', 143: 'IMAP', 443: 'HTTPS', 445: 'SMB',
        993: 'IMAPS', 995: 'POP3S', 1433: 'MSSQL', 1521: 'Oracle',
        3306: 'MySQL', 3389: 'RDP', 5432: 'PostgreSQL', 5900: 'VNC',
        6379: 'Redis', 8080: 'HTTP-Alt', 8443: 'HTTPS-Alt', 27017: 'MongoDB',
        9200: 'Elasticsearch', 11211: 'Memcached', 6443: 'Kubernetes'
    }
    
    GEOIP_APIS = [
        ("http://ip-api.com/json/{ip}?fields=status,message,country,countryCode,region,regionName,city,zip,lat,lon,timezone,isp,org,as,asname,proxy,hosting,mobile,query", "ip-api"),
        ("https://ipapi.co/{ip}/json/", "ipapi"),
        ("https://ipinfo.io/{ip}/json", "ipinfo"),
        ("https://ipwhois.app/json/{ip}", "ipwhois"),
    ]
    
    # Known Tor exit nodes check domains
    TOR_CHECK_DOMAINS = [
        "{rev}.tor.dan.me.uk",
        "{rev}.torexit.dan.me.uk",
    ]
    
    # DNS Blacklists
    DNSBL_SERVERS = [
        'zen.spamhaus.org',
        'bl.spamcop.net',
        'b.barracudacentral.org',
        'dnsbl.sorbs.net',
        'spam.dnsbl.sorbs.net',
        'cbl.abuseat.org',
        'dnsbl-1.uceprotect.net',
        'psbl.surriel.com',
    ]
    
    def __init__(self, http_client: HTTPClient):
        self.http = http_client
    
    def gather(self, ip: str, intensity: ScanIntensity = ScanIntensity.NORMAL) -> IPInfo:
        """Gather comprehensive IP intelligence"""
        info = IPInfo(ip=ip)
        
        # Validate and get basic info
        try:
            addr = ipaddress.ip_address(ip)
            info.version = addr.version
            info.is_private = addr.is_private
            info.is_reserved = addr.is_reserved
            info.is_multicast = addr.is_multicast
            info.is_loopback = addr.is_loopback
        except ValueError:
            return info
        
        # Skip detailed lookup for private/special IPs
        if info.is_private or info.is_loopback or info.is_reserved:
            info.hostname = self._get_hostname(ip)
            return info
        
        # Geolocation from multiple sources
        geo_data = self._get_geolocation(ip)
        if geo_data:
            info.country = geo_data.get('country') or geo_data.get('country_name')
            info.country_code = geo_data.get('countryCode') or geo_data.get('country_code')
            info.city = geo_data.get('city')
            info.region = geo_data.get('region') or geo_data.get('regionName')
            info.postal_code = geo_data.get('zip') or geo_data.get('postal')
            info.timezone = geo_data.get('timezone')
            info.latitude = geo_data.get('lat') or geo_data.get('latitude')
            info.longitude = geo_data.get('lon') or geo_data.get('longitude')
            info.isp = geo_data.get('isp')
            info.org = geo_data.get('org')
            info.asn = geo_data.get('as') or geo_data.get('asn')
            info.asn_name = geo_data.get('asname') or geo_data.get('as_name')
            info.is_proxy = geo_data.get('proxy', False)
            info.is_datacenter = geo_data.get('hosting', False)
            info.is_mobile = geo_data.get('mobile', False)
        
        # Reverse DNS
        info.reverse_dns = self._get_reverse_dns(ip)
        info.hostname = info.reverse_dns
        
        # PTR records
        info.ptr_records = self._get_ptr_records(ip)
        
        # Tor detection
        info.is_tor = self._check_tor_exit(ip)
        
        # VPN detection (heuristic)
        info.is_vpn = self._detect_vpn(info)
        
        # Port scan (if not passive)
        if intensity != ScanIntensity.PASSIVE:
            info.open_ports, info.services = self._scan_ports_with_banners(ip, intensity)
        
        # Blacklist check
        if intensity in [ScanIntensity.NORMAL, ScanIntensity.AGGRESSIVE]:
            info.blacklists = self._check_blacklists(ip)
        
        # Calculate reputation
        info.reputation_score = self._calculate_reputation(info)
        
        # Determine threat types
        info.threat_types = self._determine_threats(info)
        
        logger.info(f"IP intel gathered for {ip}")
        return info
    
    def _get_geolocation(self, ip: str) -> Optional[Dict]:
        """Get IP geolocation from multiple sources"""
        for api_url, source in self.GEOIP_APIS:
            try:
                url = api_url.format(ip=ip)
                data = self.http.get_json(url)
                if data:
                    if data.get('status') == 'fail':
                        continue
                    data['_source'] = source
                    return data
            except:
                continue
        return None
    
    def _get_hostname(self, ip: str) -> Optional[str]:
        """Get hostname for IP"""
        try:
            return socket.gethostbyaddr(ip)[0]
        except:
            return None
    
    def _get_reverse_dns(self, ip: str) -> Optional[str]:
        """Get reverse DNS for IP"""
        try:
            return socket.gethostbyaddr(ip)[0]
        except:
            return None
    
    def _get_ptr_records(self, ip: str) -> List[str]:
        """Get PTR records"""
        records = []
        if HAS_DNS:
            try:
                rev_name = dns.reversename.from_address(ip)
                answers = dns.resolver.resolve(rev_name, 'PTR')
                records = [str(r) for r in answers]
            except:
                pass
        return records
    
    def _check_tor_exit(self, ip: str) -> bool:
        """Check if IP is a Tor exit node"""
        rev_ip = '.'.join(reversed(ip.split('.')))
        
        for domain_template in self.TOR_CHECK_DOMAINS:
            try:
                domain = domain_template.format(rev=rev_ip)
                socket.gethostbyname(domain)
                return True
            except:
                pass
        
        # Also check known Tor exit list
        try:
            resp = self.http.get("https://check.torproject.org/torbulkexitlist")
            if resp and resp.status_code == 200:
                if ip in resp.text:
                    return True
        except:
            pass
        
        return False
    
    def _detect_vpn(self, info: IPInfo) -> bool:
        """Heuristic VPN detection"""
        vpn_keywords = ['vpn', 'proxy', 'tunnel', 'private', 'anonymous', 'hide', 
                       'nord', 'express', 'surfshark', 'cyberghost', 'pia']
        
        check_fields = [info.hostname, info.org, info.isp, info.asn_name]
        for field in check_fields:
            if field:
                field_lower = field.lower()
                if any(kw in field_lower for kw in vpn_keywords):
                    return True
        
        return info.is_proxy or info.is_datacenter
    
    def _scan_ports_with_banners(self, ip: str, intensity: ScanIntensity) -> Tuple[List[Dict], List[Dict]]:
        """Scan ports and grab service banners"""
        if intensity == ScanIntensity.LIGHT:
            ports_to_scan = [22, 80, 443]
        elif intensity == ScanIntensity.AGGRESSIVE:
            ports_to_scan = list(self.COMMON_PORTS.keys()) + [8000, 8888, 9000, 9090, 10000]
        else:
            ports_to_scan = list(self.COMMON_PORTS.keys())
        
        open_ports = []
        services = []
        
        def scan_port(port):
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(2)
                result = sock.connect_ex((ip, port))
                
                if result == 0:
                    port_info = {
                        'port': port,
                        'service': self.COMMON_PORTS.get(port, 'unknown'),
                        'state': 'open'
                    }
                    
                    # Try to grab banner
                    try:
                        if port in [80, 8080, 8000]:
                            sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
                        elif port == 22:
                            pass  # SSH sends banner automatically
                        else:
                            sock.send(b"\r\n")
                        
                        sock.settimeout(2)
                        banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
                        if banner:
                            port_info['banner'] = banner[:200]
                    except:
                        pass
                    
                    open_ports.append(port_info)
                    services.append({
                        'port': port,
                        'name': self.COMMON_PORTS.get(port, 'unknown'),
                        'banner': port_info.get('banner', '')
                    })
                
                sock.close()
            except:
                pass
        
        with ThreadPoolExecutor(max_workers=30) as executor:
            executor.map(scan_port, ports_to_scan)
        
        return open_ports, services
    
    def _check_blacklists(self, ip: str) -> List[str]:
        """Check IP against DNS blacklists"""
        listed_on = []
        rev_ip = '.'.join(reversed(ip.split('.')))
        
        def check_dnsbl(dnsbl):
            try:
                query = f"{rev_ip}.{dnsbl}"
                socket.gethostbyname(query)
                listed_on.append(dnsbl)
            except:
                pass
        
        with ThreadPoolExecutor(max_workers=10) as executor:
            executor.map(check_dnsbl, self.DNSBL_SERVERS)
        
        return listed_on
    
    def _calculate_reputation(self, info: IPInfo) -> int:
        """Calculate IP reputation score (0-100)"""
        score = 70  # Start slightly positive
        
        # Negative factors
        if info.is_tor:
            score -= 30
        if info.is_vpn:
            score -= 15
        if info.is_proxy:
            score -= 20
        if info.is_datacenter:
            score -= 10
        if info.blacklists:
            score -= len(info.blacklists) * 10
        
        # Check for suspicious ports
        suspicious_ports = [23, 445, 3389, 5900]  # Telnet, SMB, RDP, VNC
        for port_info in info.open_ports:
            if port_info.get('port') in suspicious_ports:
                score -= 5
        
        return max(0, min(100, score))
    
    def _determine_threats(self, info: IPInfo) -> List[str]:
        """Determine threat types based on gathered info"""
        threats = []
        
        if info.is_tor:
            threats.append("TOR_EXIT_NODE")
        if info.is_vpn:
            threats.append("VPN_PROXY")
        if info.blacklists:
            threats.append("BLACKLISTED")
        if info.is_datacenter and not info.is_vpn:
            threats.append("DATACENTER_IP")
        
        # Check for potentially malicious services
        for port_info in info.open_ports:
            port = port_info.get('port')
            if port == 23:
                threats.append("TELNET_EXPOSED")
            elif port == 3389:
                threats.append("RDP_EXPOSED")
            elif port == 445:
                threats.append("SMB_EXPOSED")
        
        return threats
    
    def bulk_lookup(self, ips: List[str], intensity: ScanIntensity = ScanIntensity.LIGHT) -> List[IPInfo]:
        """Lookup multiple IPs"""
        results = []
        for ip in ips:
            if Validators.is_valid_ip(ip):
                results.append(self.gather(ip, intensity))
        return results


# ═══════════════════════════════════════════════════════════════════════════════
# EMAIL INTELLIGENCE - Advanced Email Analysis
# ═══════════════════════════════════════════════════════════════════════════════

class EmailIntel:
    """Advanced email intelligence gathering"""
    
    FREE_EMAIL_PROVIDERS = {
        'gmail.com', 'yahoo.com', 'hotmail.com', 'outlook.com', 'aol.com',
        'icloud.com', 'mail.com', 'protonmail.com', 'proton.me', 'zoho.com', 
        'yandex.com', 'yandex.ru', 'gmx.com', 'gmx.net', 'live.com', 'msn.com', 
        'me.com', 'inbox.com', 'mail.ru', 'rambler.ru', 'qq.com', '163.com',
        'sina.com', 'rediffmail.com', 'tutanota.com', 'fastmail.com'
    }
    
    DISPOSABLE_DOMAINS = {
        'tempmail.com', 'guerrillamail.com', '10minutemail.com', 'mailinator.com',
        'throwaway.email', 'temp-mail.org', 'fakeinbox.com', 'getnada.com',
        'maildrop.cc', 'dispostable.com', 'yopmail.com', 'trashmail.com',
        'sharklasers.com', 'guerrillamail.info', 'grr.la', 'guerrillamail.biz',
        'guerrillamail.de', 'guerrillamail.net', 'guerrillamail.org', 'spam4.me',
        'tempail.com', 'tempr.email', 'throwawaymail.com', 'mailnesia.com',
        'mohmal.com', 'tempmailo.com', 'emailondeck.com', 'mintemail.com',
        'mytemp.email', 'mt2015.com', 'emailfake.com', 'crazymailing.com'
    }
    
    ROLE_ACCOUNTS = {
        'admin', 'administrator', 'webmaster', 'hostmaster', 'postmaster',
        'info', 'support', 'sales', 'contact', 'help', 'abuse', 'noreply',
        'no-reply', 'mailer-daemon', 'root', 'security', 'billing', 'marketing',
        'hr', 'jobs', 'careers', 'press', 'media', 'legal', 'privacy', 'feedback'
    }
    
    def __init__(self, http_client: HTTPClient, domain_intel: 'DomainIntel'):
        self.http = http_client
        self.domain_intel = domain_intel
    
    def gather(self, email: str) -> EmailInfo:
        """Gather comprehensive email intelligence"""
        email = email.lower().strip()
        info = EmailInfo(email=email)
        
        # Validate format
        info.is_valid_format = Validators.is_valid_email(email)
        info.is_valid_syntax = self._validate_syntax(email)
        
        if not info.is_valid_format:
            return info
        
        # Parse email
        parts = email.split('@')
        info.username = parts[0]
        info.domain = parts[1]
        
        # Check provider type
        info.is_free_provider = info.domain in self.FREE_EMAIL_PROVIDERS
        info.is_disposable = self._check_disposable(info.domain)
        info.is_role_account = info.username in self.ROLE_ACCOUNTS
        
        # MX records check
        info.mx_exists, info.mx_records = self._check_mx(info.domain)
        
        # SMTP verification (careful - can be detected)
        info.smtp_check = self._smtp_verify(email, info.mx_records)
        
        # Catch-all detection
        info.is_catchall = self._check_catchall(info.domain, info.mx_records)
        
        # Gravatar
        info.gravatar_url = self._get_gravatar(email)
        
        # Search for breaches (using public APIs)
        info.breaches, info.breach_count = self._check_breaches(email)
        if info.breaches:
            dates = [b.get('date') for b in info.breaches if b.get('date')]
            if dates:
                info.first_breach_date = min(dates)
        
        # Social profiles
        info.social_profiles = self._find_social_profiles(email, info.username)
        
        # Related emails and domains
        info.related_emails = self._find_related_emails(email, info.username, info.domain)
        info.related_domains = self._find_related_domains(info.domain)
        
        # Deliverability assessment
        info.deliverability = self._assess_deliverability(info)
        
        # Reputation score
        info.reputation_score = self._calculate_reputation(info)
        
        logger.info(f"Email intel gathered for {email}")
        return info
    
    def _validate_syntax(self, email: str) -> bool:
        """Advanced email syntax validation"""
        if not email or '@' not in email:
            return False
        
        local, domain = email.rsplit('@', 1)
        
        # Check local part
        if not local or len(local) > 64:
            return False
        if local.startswith('.') or local.endswith('.'):
            return False
        if '..' in local:
            return False
        
        # Check domain
        if not domain or len(domain) > 255:
            return False
        if not Validators.is_valid_domain(domain):
            return False
        
        return True
    
    def _check_disposable(self, domain: str) -> bool:
        """Check if domain is disposable email provider"""
        if domain in self.DISPOSABLE_DOMAINS:
            return True
        
        # Check against online API
        try:
            resp = self.http.get_json(f"https://open.kickbox.com/v1/disposable/{domain}")
            if resp:
                return resp.get('disposable', False)
        except:
            pass
        
        return False
    
    def _check_mx(self, domain: str) -> Tuple[bool, List[str]]:
        """Check MX records"""
        records = []
        
        if HAS_DNS:
            try:
                answers = dns.resolver.resolve(domain, 'MX')
                records = [f"{r.preference} {r.exchange}" for r in answers]
                return True, records
            except:
                pass
        
        # Fallback
        try:
            socket.gethostbyname(f"mail.{domain}")
            return True, [f"mail.{domain}"]
        except:
            try:
                socket.gethostbyname(domain)
                return True, [domain]
            except:
                return False, []
    
    def _smtp_verify(self, email: str, mx_records: List[str]) -> bool:
        """Verify email via SMTP (basic check)"""
        if not mx_records:
            return False
        
        # Extract MX host
        mx_host = mx_records[0].split()[-1].rstrip('.')
        
        try:
            import smtplib
            smtp = smtplib.SMTP(timeout=10)
            smtp.connect(mx_host)
            smtp.helo('verify.local')
            smtp.mail('verify@verify.local')
            code, _ = smtp.rcpt(email)
            smtp.quit()
            return code == 250
        except:
            return False
    
    def _check_catchall(self, domain: str, mx_records: List[str]) -> bool:
        """Check if domain has catch-all enabled"""
        if not mx_records:
            return False
        
        # Generate random email
        import random
        import string
        random_user = ''.join(random.choices(string.ascii_lowercase, k=20))
        test_email = f"{random_user}@{domain}"
        
        return self._smtp_verify(test_email, mx_records)
    
    def _get_gravatar(self, email: str) -> Optional[str]:
        """Get Gravatar URL"""
        email_hash = hashlib.md5(email.lower().encode()).hexdigest()
        url = f"https://www.gravatar.com/avatar/{email_hash}?d=404"
        
        try:
            resp = self.http.head(url)
            if resp and resp.status_code == 200:
                return f"https://www.gravatar.com/avatar/{email_hash}"
        except:
            pass
        
        return None
    
    def _check_breaches(self, email: str) -> Tuple[List[Dict], int]:
        """Check for data breaches (using public sources)"""
        breaches = []
        
        # Check Have I Been Pwned (if API key available)
        # For now, use alternative public sources
        
        # Check breach directory
        try:
            # Using dehashed or similar public API
            email_hash = hashlib.sha256(email.encode()).hexdigest()
            # This would query breach databases
        except:
            pass
        
        return breaches, len(breaches)
    
    def _find_social_profiles(self, email: str, username: str) -> List[Dict]:
        """Find social media profiles"""
        profiles = []
        
        platforms = {
            'GitHub': f"https://api.github.com/users/{username}",
            'Gravatar': f"https://en.gravatar.com/{hashlib.md5(email.encode()).hexdigest()}.json",
        }
        
        for platform, url in platforms.items():
            try:
                resp = self.http.get(url)
                if resp and resp.status_code == 200:
                    profiles.append({
                        'platform': platform,
                        'url': url.replace('/api.', '/').replace('.json', ''),
                        'found': True
                    })
            except:
                pass
        
        return profiles
    
    def _find_related_emails(self, email: str, username: str, domain: str) -> List[str]:
        """Find potentially related email addresses"""
        related = []
        
        # Common variations
        if '.' in username:
            # john.doe -> johndoe
            related.append(f"{username.replace('.', '')}@{domain}")
        else:
            # johndoe -> john.doe (if looks like name)
            if len(username) > 5:
                for i in range(3, len(username)-2):
                    variant = f"{username[:i]}.{username[i:]}@{domain}"
                    related.append(variant)
                    break
        
        # Common domain variations
        for provider in ['gmail.com', 'yahoo.com', 'outlook.com']:
            if provider != domain:
                related.append(f"{username}@{provider}")
        
        return related[:5]  # Limit results
    
    def _find_related_domains(self, domain: str) -> List[str]:
        """Find related domains"""
        related = []
        base = domain.rsplit('.', 1)[0]
        tlds = ['.com', '.net', '.org', '.io', '.co', '.info', '.biz']
        
        for tld in tlds:
            test_domain = base + tld
            if test_domain != domain:
                try:
                    socket.gethostbyname(test_domain)
                    related.append(test_domain)
                except:
                    pass
        
        return related
    
    def _assess_deliverability(self, info: EmailInfo) -> str:
        """Assess email deliverability"""
        if info.is_disposable:
            return "undeliverable"
        if not info.mx_exists:
            return "undeliverable"
        if info.smtp_check:
            return "deliverable"
        if info.is_catchall:
            return "risky"
        if info.mx_exists:
            return "unknown"
        return "undeliverable"
    
    def _calculate_reputation(self, info: EmailInfo) -> int:
        """Calculate email reputation score"""
        score = 50
        
        # Positive
        if info.mx_exists:
            score += 15
        if info.smtp_check:
            score += 15
        if info.gravatar_url:
            score += 10
        if info.social_profiles:
            score += 5
        
        # Negative
        if info.is_disposable:
            score -= 40
        if info.is_role_account:
            score -= 10
        if info.breach_count > 0:
            score -= min(info.breach_count * 5, 20)
        if info.is_catchall:
            score -= 10
        
        return max(0, min(100, score))


# ═══════════════════════════════════════════════════════════════════════════════
# USERNAME INTELLIGENCE - Multi-Platform Search
# ═══════════════════════════════════════════════════════════════════════════════

class UsernameIntel:
    """Username intelligence gathering across 50+ platforms"""
    
    PLATFORMS = {
        # Social Media
        'GitHub': ('https://github.com/{username}', 200),
        'Twitter': ('https://twitter.com/{username}', 200),
        'Instagram': ('https://instagram.com/{username}', 200),
        'Facebook': ('https://facebook.com/{username}', 200),
        'LinkedIn': ('https://linkedin.com/in/{username}', 200),
        'TikTok': ('https://tiktok.com/@{username}', 200),
        'YouTube': ('https://youtube.com/@{username}', 200),
        'Reddit': ('https://reddit.com/user/{username}', 200),
        'Pinterest': ('https://pinterest.com/{username}', 200),
        'Tumblr': ('https://{username}.tumblr.com', 200),
        'Snapchat': ('https://snapchat.com/add/{username}', 200),
        
        # Professional
        'Medium': ('https://medium.com/@{username}', 200),
        'Dev.to': ('https://dev.to/{username}', 200),
        'HackerNews': ('https://news.ycombinator.com/user?id={username}', 200),
        'StackOverflow': ('https://stackoverflow.com/users/{username}', 200),
        'Kaggle': ('https://kaggle.com/{username}', 200),
        'Behance': ('https://behance.net/{username}', 200),
        'Dribbble': ('https://dribbble.com/{username}', 200),
        'Figma': ('https://figma.com/@{username}', 200),
        
        # Development
        'GitLab': ('https://gitlab.com/{username}', 200),
        'Bitbucket': ('https://bitbucket.org/{username}', 200),
        'NPM': ('https://npmjs.com/~{username}', 200),
        'PyPI': ('https://pypi.org/user/{username}', 200),
        'DockerHub': ('https://hub.docker.com/u/{username}', 200),
        'Replit': ('https://replit.com/@{username}', 200),
        'CodePen': ('https://codepen.io/{username}', 200),
        'Glitch': ('https://glitch.com/@{username}', 200),
        
        # Gaming
        'Steam': ('https://steamcommunity.com/id/{username}', 200),
        'Twitch': ('https://twitch.tv/{username}', 200),
        'Xbox': ('https://xboxgamertag.com/search/{username}', 200),
        'PlayStation': ('https://psnprofiles.com/{username}', 200),
        'Epic Games': ('https://fortnitetracker.com/profile/all/{username}', 200),
        'Roblox': ('https://roblox.com/users/profile?username={username}', 200),
        'Minecraft': ('https://namemc.com/profile/{username}', 200),
        
        # Music & Media
        'Spotify': ('https://open.spotify.com/user/{username}', 200),
        'SoundCloud': ('https://soundcloud.com/{username}', 200),
        'Bandcamp': ('https://{username}.bandcamp.com', 200),
        'Last.fm': ('https://last.fm/user/{username}', 200),
        'Vimeo': ('https://vimeo.com/{username}', 200),
        'Flickr': ('https://flickr.com/people/{username}', 200),
        'DeviantArt': ('https://deviantart.com/{username}', 200),
        
        # Communication
        'Telegram': ('https://t.me/{username}', 200),
        'Discord': ('https://discord.com/users/{username}', 200),
        'Keybase': ('https://keybase.io/{username}', 200),
        'Mastodon': ('https://mastodon.social/@{username}', 200),
        
        # Freelance & Business
        'Fiverr': ('https://fiverr.com/{username}', 200),
        'Upwork': ('https://upwork.com/freelancers/~{username}', 200),
        'Freelancer': ('https://freelancer.com/u/{username}', 200),
        'Patreon': ('https://patreon.com/{username}', 200),
        'BuyMeACoffee': ('https://buymeacoffee.com/{username}', 200),
        'Ko-fi': ('https://ko-fi.com/{username}', 200),
        'Gumroad': ('https://gumroad.com/{username}', 200),
        
        # Other
        'Quora': ('https://quora.com/profile/{username}', 200),
        'Goodreads': ('https://goodreads.com/{username}', 200),
        'Letterboxd': ('https://letterboxd.com/{username}', 200),
        'Trello': ('https://trello.com/{username}', 200),
        'About.me': ('https://about.me/{username}', 200),
        'Linktree': ('https://linktr.ee/{username}', 200),
        'Gravatar': ('https://gravatar.com/{username}', 200),
    }
    
    def __init__(self, http_client: HTTPClient):
        self.http = http_client
    
    def search(self, username: str, platforms: List[str] = None) -> Dict[str, Dict]:
        """Search for username across platforms"""
        results = {}
        
        if platforms:
            search_platforms = {k: v for k, v in self.PLATFORMS.items() if k in platforms}
        else:
            search_platforms = self.PLATFORMS
        
        def check_platform(platform: str, url_template: Tuple[str, int]):
            url, expected_code = url_template
            url = url.format(username=username)
            
            try:
                resp = self.http.get(url, allow_redirects=False)
                if resp:
                    exists = resp.status_code == expected_code
                    
                    # Additional checks for false positives
                    if exists and resp.status_code == 200:
                        content = resp.text.lower()
                        # Check for "not found" messages
                        not_found_indicators = ['not found', 'doesn\'t exist', 'page not found', 
                                               'user not found', 'no user', '404']
                        if any(ind in content for ind in not_found_indicators):
                            exists = False
                    
                    results[platform] = {
                        'url': url,
                        'exists': exists,
                        'status_code': resp.status_code,
                        'response_time': resp.elapsed.total_seconds() if hasattr(resp, 'elapsed') else None
                    }
            except Exception as e:
                results[platform] = {
                    'url': url,
                    'exists': False,
                    'error': str(e)
                }
        
        # Use threading for faster search
        with ThreadPoolExecutor(max_workers=20) as executor:
            futures = []
            for platform, url_template in search_platforms.items():
                futures.append(executor.submit(check_platform, platform, url_template))
            
            for future in as_completed(futures):
                try:
                    future.result(timeout=15)
                except:
                    pass
        
        logger.info(f"Username search completed for {username}")
        return results
    
    def get_found_profiles(self, username: str) -> List[Dict]:
        """Get only found profiles"""
        all_results = self.search(username)
        found = []
        
        for platform, data in all_results.items():
            if data.get('exists'):
                found.append({
                    'platform': platform,
                    'url': data['url'],
                    'response_time': data.get('response_time')
                })
        
        return sorted(found, key=lambda x: x['platform'])
    
    def generate_report(self, username: str) -> Dict:
        """Generate comprehensive username report"""
        results = self.search(username)
        
        found = [p for p, d in results.items() if d.get('exists')]
        not_found = [p for p, d in results.items() if not d.get('exists')]
        errors = [p for p, d in results.items() if d.get('error')]
        
        return {
            'username': username,
            'total_platforms': len(results),
            'found_count': len(found),
            'not_found_count': len(not_found),
            'error_count': len(errors),
            'found_platforms': found,
            'profiles': {p: results[p] for p in found},
            'presence_score': round(len(found) / len(results) * 100, 2) if results else 0
        }


# ═══════════════════════════════════════════════════════════════════════════════
# PHONE INTELLIGENCE - Advanced Phone Number Analysis & Lookup
# ═══════════════════════════════════════════════════════════════════════════════

class PhoneIntel:
    """Advanced phone number intelligence gathering with owner lookup"""
    
    COUNTRY_CODES = {
        '1': {'country': 'United States/Canada', 'region': 'North America', 'iso': 'US/CA', 'currency': 'USD/CAD'},
        '7': {'country': 'Russia/Kazakhstan', 'region': 'Europe/Asia', 'iso': 'RU/KZ', 'currency': 'RUB/KZT'},
        '20': {'country': 'Egypt', 'region': 'Africa', 'iso': 'EG', 'currency': 'EGP'},
        '27': {'country': 'South Africa', 'region': 'Africa', 'iso': 'ZA', 'currency': 'ZAR'},
        '30': {'country': 'Greece', 'region': 'Europe', 'iso': 'GR', 'currency': 'EUR'},
        '31': {'country': 'Netherlands', 'region': 'Europe', 'iso': 'NL', 'currency': 'EUR'},
        '32': {'country': 'Belgium', 'region': 'Europe', 'iso': 'BE', 'currency': 'EUR'},
        '33': {'country': 'France', 'region': 'Europe', 'iso': 'FR', 'currency': 'EUR'},
        '34': {'country': 'Spain', 'region': 'Europe', 'iso': 'ES', 'currency': 'EUR'},
        '36': {'country': 'Hungary', 'region': 'Europe', 'iso': 'HU', 'currency': 'HUF'},
        '39': {'country': 'Italy', 'region': 'Europe', 'iso': 'IT', 'currency': 'EUR'},
        '40': {'country': 'Romania', 'region': 'Europe', 'iso': 'RO', 'currency': 'RON'},
        '41': {'country': 'Switzerland', 'region': 'Europe', 'iso': 'CH', 'currency': 'CHF'},
        '43': {'country': 'Austria', 'region': 'Europe', 'iso': 'AT', 'currency': 'EUR'},
        '44': {'country': 'United Kingdom', 'region': 'Europe', 'iso': 'GB', 'currency': 'GBP'},
        '45': {'country': 'Denmark', 'region': 'Europe', 'iso': 'DK', 'currency': 'DKK'},
        '46': {'country': 'Sweden', 'region': 'Europe', 'iso': 'SE', 'currency': 'SEK'},
        '47': {'country': 'Norway', 'region': 'Europe', 'iso': 'NO', 'currency': 'NOK'},
        '48': {'country': 'Poland', 'region': 'Europe', 'iso': 'PL', 'currency': 'PLN'},
        '49': {'country': 'Germany', 'region': 'Europe', 'iso': 'DE', 'currency': 'EUR'},
        '51': {'country': 'Peru', 'region': 'South America', 'iso': 'PE', 'currency': 'PEN'},
        '52': {'country': 'Mexico', 'region': 'North America', 'iso': 'MX', 'currency': 'MXN'},
        '53': {'country': 'Cuba', 'region': 'Caribbean', 'iso': 'CU', 'currency': 'CUP'},
        '54': {'country': 'Argentina', 'region': 'South America', 'iso': 'AR', 'currency': 'ARS'},
        '55': {'country': 'Brazil', 'region': 'South America', 'iso': 'BR', 'currency': 'BRL'},
        '56': {'country': 'Chile', 'region': 'South America', 'iso': 'CL', 'currency': 'CLP'},
        '57': {'country': 'Colombia', 'region': 'South America', 'iso': 'CO', 'currency': 'COP'},
        '58': {'country': 'Venezuela', 'region': 'South America', 'iso': 'VE', 'currency': 'VES'},
        '60': {'country': 'Malaysia', 'region': 'Asia', 'iso': 'MY', 'currency': 'MYR'},
        '61': {'country': 'Australia', 'region': 'Oceania', 'iso': 'AU', 'currency': 'AUD'},
        '62': {'country': 'Indonesia', 'region': 'Asia', 'iso': 'ID', 'currency': 'IDR'},
        '63': {'country': 'Philippines', 'region': 'Asia', 'iso': 'PH', 'currency': 'PHP'},
        '64': {'country': 'New Zealand', 'region': 'Oceania', 'iso': 'NZ', 'currency': 'NZD'},
        '65': {'country': 'Singapore', 'region': 'Asia', 'iso': 'SG', 'currency': 'SGD'},
        '66': {'country': 'Thailand', 'region': 'Asia', 'iso': 'TH', 'currency': 'THB'},
        '81': {'country': 'Japan', 'region': 'Asia', 'iso': 'JP', 'currency': 'JPY'},
        '82': {'country': 'South Korea', 'region': 'Asia', 'iso': 'KR', 'currency': 'KRW'},
        '84': {'country': 'Vietnam', 'region': 'Asia', 'iso': 'VN', 'currency': 'VND'},
        '86': {'country': 'China', 'region': 'Asia', 'iso': 'CN', 'currency': 'CNY'},
        '90': {'country': 'Turkey', 'region': 'Europe/Asia', 'iso': 'TR', 'currency': 'TRY'},
        '91': {'country': 'India', 'region': 'Asia', 'iso': 'IN', 'currency': 'INR'},
        '92': {'country': 'Pakistan', 'region': 'Asia', 'iso': 'PK', 'currency': 'PKR'},
        '93': {'country': 'Afghanistan', 'region': 'Asia', 'iso': 'AF', 'currency': 'AFN'},
        '94': {'country': 'Sri Lanka', 'region': 'Asia', 'iso': 'LK', 'currency': 'LKR'},
        '95': {'country': 'Myanmar', 'region': 'Asia', 'iso': 'MM', 'currency': 'MMK'},
        '98': {'country': 'Iran', 'region': 'Asia', 'iso': 'IR', 'currency': 'IRR'},
        '212': {'country': 'Morocco', 'region': 'Africa', 'iso': 'MA', 'currency': 'MAD'},
        '213': {'country': 'Algeria', 'region': 'Africa', 'iso': 'DZ', 'currency': 'DZD'},
        '216': {'country': 'Tunisia', 'region': 'Africa', 'iso': 'TN', 'currency': 'TND'},
        '218': {'country': 'Libya', 'region': 'Africa', 'iso': 'LY', 'currency': 'LYD'},
        '234': {'country': 'Nigeria', 'region': 'Africa', 'iso': 'NG', 'currency': 'NGN'},
        '254': {'country': 'Kenya', 'region': 'Africa', 'iso': 'KE', 'currency': 'KES'},
        '255': {'country': 'Tanzania', 'region': 'Africa', 'iso': 'TZ', 'currency': 'TZS'},
        '256': {'country': 'Uganda', 'region': 'Africa', 'iso': 'UG', 'currency': 'UGX'},
        '880': {'country': 'Bangladesh', 'region': 'Asia', 'iso': 'BD', 'currency': 'BDT'},
        '886': {'country': 'Taiwan', 'region': 'Asia', 'iso': 'TW', 'currency': 'TWD'},
        '966': {'country': 'Saudi Arabia', 'region': 'Middle East', 'iso': 'SA', 'currency': 'SAR'},
        '971': {'country': 'UAE', 'region': 'Middle East', 'iso': 'AE', 'currency': 'AED'},
        '972': {'country': 'Israel', 'region': 'Middle East', 'iso': 'IL', 'currency': 'ILS'},
        '974': {'country': 'Qatar', 'region': 'Middle East', 'iso': 'QA', 'currency': 'QAR'},
        '977': {'country': 'Nepal', 'region': 'Asia', 'iso': 'NP', 'currency': 'NPR'},
    }
    
    # Carrier prefixes for major countries
    CARRIER_PREFIXES = {
        '91': {  # India
            '70': 'BSNL/Airtel', '71': 'BSNL', '72': 'Vodafone Idea', '73': 'BSNL/Airtel',
            '74': 'BSNL', '75': 'Vodafone Idea', '76': 'Vodafone Idea', '77': 'Airtel/BSNL',
            '78': 'Airtel/Jio', '79': 'BSNL', '80': 'BSNL', '81': 'Jio', '82': 'Airtel',
            '83': 'Jio', '84': 'Vodafone Idea', '85': 'Jio', '86': 'Vodafone Idea',
            '87': 'Jio', '88': 'Jio', '89': 'Jio', '90': 'Airtel', '91': 'Vodafone Idea',
            '92': 'Airtel', '93': 'Airtel', '94': 'Vodafone Idea', '95': 'Vodafone Idea',
            '96': 'Jio', '97': 'Airtel', '98': 'Airtel', '99': 'Airtel/BSNL',
        },
        '1': {  # US
            '201': 'New Jersey', '202': 'Washington DC', '203': 'Connecticut',
            '212': 'New York City', '213': 'Los Angeles', '214': 'Dallas',
            '310': 'Los Angeles', '312': 'Chicago', '404': 'Atlanta',
            '415': 'San Francisco', '512': 'Austin', '617': 'Boston',
            '702': 'Las Vegas', '713': 'Houston', '818': 'Los Angeles',
        },
        '44': {  # UK
            '71': 'London', '72': 'London', '73': 'London', '74': 'Mobile',
            '75': 'Mobile', '76': 'Mobile', '77': 'Mobile', '78': 'Mobile', '79': 'Mobile',
        },
    }
    
    # Timezone mapping
    COUNTRY_TIMEZONES = {
        'US': ['America/New_York', 'America/Chicago', 'America/Denver', 'America/Los_Angeles'],
        'IN': ['Asia/Kolkata'],
        'GB': ['Europe/London'],
        'AU': ['Australia/Sydney', 'Australia/Melbourne', 'Australia/Perth'],
        'JP': ['Asia/Tokyo'],
        'CN': ['Asia/Shanghai'],
        'DE': ['Europe/Berlin'],
        'FR': ['Europe/Paris'],
        'BR': ['America/Sao_Paulo'],
    }
    
    def __init__(self, http_client: HTTPClient):
        self.http = http_client
    
    def analyze(self, phone: str) -> Dict:
        """Comprehensive phone number analysis with owner lookup"""
        # Clean the number
        cleaned = re.sub(r'[\s\-\(\)\.\+]', '', phone)
        if cleaned.startswith('00'):
            cleaned = cleaned[2:]
        
        result = {
            'original_input': phone,
            'cleaned_number': cleaned,
            'valid': False,
            'number_info': {
                'e164_format': None,
                'international_format': None,
                'national_format': None,
                'country_code': None,
                'national_number': None,
                'number_length': len(cleaned),
            },
            'location': {
                'country': None,
                'country_iso': None,
                'region': None,
                'city': None,
                'timezone': None,
                'currency': None,
            },
            'carrier_info': {
                'carrier': None,
                'line_type': None,
                'is_mobile': None,
                'is_landline': None,
                'is_voip': None,
                'is_toll_free': None,
                'mcc': None,
                'mnc': None,
            },
            'owner_info': {
                'possible_name': None,
                'name_confidence': None,
                'possible_address': None,
                'email_associated': None,
                'social_profiles': [],
                'public_records': False,
            },
            'risk_assessment': {
                'spam_score': 0,
                'fraud_risk': 'low',
                'reported_spam': False,
                'reported_scam': False,
                'robocall_likelihood': 'low',
            },
            'additional_info': {
                'is_valid_format': False,
                'is_possible_number': False,
                'is_disposable': False,
                'is_virtual': False,
                'ported': None,
                'roaming': None,
            },
            'lookup_sources': [],
            'analysis_timestamp': time.time(),
        }
        
        # Validate number
        if not cleaned.isdigit() or len(cleaned) < 7 or len(cleaned) > 15:
            result['additional_info']['is_valid_format'] = False
            return result
        
        result['valid'] = True
        result['additional_info']['is_valid_format'] = True
        result['additional_info']['is_possible_number'] = True
        
        # Detect country code
        country_info = self._detect_country(cleaned)
        if country_info:
            result['number_info']['country_code'] = country_info['code']
            result['number_info']['national_number'] = country_info['national']
            result['number_info']['e164_format'] = f"+{cleaned}"
            result['number_info']['international_format'] = f"+{country_info['code']} {country_info['national']}"
            
            result['location']['country'] = country_info['country']
            result['location']['country_iso'] = country_info['iso']
            result['location']['region'] = country_info['region']
            result['location']['currency'] = country_info['currency']
            result['location']['timezone'] = self._get_timezone(country_info['iso'])
        
        # Detect carrier
        carrier_info = self._detect_carrier(cleaned, result['number_info']['country_code'])
        result['carrier_info'].update(carrier_info)
        
        # Format number
        result['number_info']['national_format'] = self._format_national(
            result['number_info']['national_number'],
            result['number_info']['country_code']
        )
        
        # Detect line type
        line_type = self._detect_line_type(cleaned, result['number_info']['country_code'])
        result['carrier_info']['line_type'] = line_type
        result['carrier_info']['is_mobile'] = line_type == 'mobile'
        result['carrier_info']['is_landline'] = line_type == 'landline'
        result['carrier_info']['is_voip'] = line_type == 'voip'
        result['carrier_info']['is_toll_free'] = self._is_toll_free(cleaned)
        
        # Perform online lookups
        self._perform_online_lookup(result)
        
        # Risk assessment
        self._assess_risk(result)
        
        # Try to find owner info (using public APIs)
        self._lookup_owner(result)
        
        result['lookup_sources'] = ['local_database', 'carrier_detection', 'format_analysis']
        
        logger.info(f"Phone intel gathered for {phone}")
        return result
    
    def _detect_country(self, number: str) -> Optional[Dict]:
        """Detect country from phone number"""
        for code_len in [3, 2, 1]:
            code = number[:code_len]
            if code in self.COUNTRY_CODES:
                info = self.COUNTRY_CODES[code]
                return {
                    'code': code,
                    'national': number[code_len:],
                    'country': info['country'],
                    'region': info['region'],
                    'iso': info['iso'],
                    'currency': info['currency'],
                }
        return None
    
    def _detect_carrier(self, number: str, country_code: str) -> Dict:
        """Detect carrier from number prefix"""
        result = {'carrier': None, 'mcc': None, 'mnc': None}
        
        if not country_code:
            return result
        
        national = number[len(country_code):]
        
        if country_code in self.CARRIER_PREFIXES:
            prefixes = self.CARRIER_PREFIXES[country_code]
            for prefix_len in [3, 2]:
                prefix = national[:prefix_len]
                if prefix in prefixes:
                    result['carrier'] = prefixes[prefix]
                    break
        
        return result
    
    def _get_timezone(self, iso_code: str) -> Optional[str]:
        """Get timezone for country"""
        if iso_code and '/' in iso_code:
            iso_code = iso_code.split('/')[0]
        
        if iso_code in self.COUNTRY_TIMEZONES:
            return self.COUNTRY_TIMEZONES[iso_code][0]
        return None
    
    def _format_national(self, national: str, country_code: str) -> Optional[str]:
        """Format number in national format"""
        if not national:
            return None
        
        if country_code == '1' and len(national) == 10:
            return f"({national[:3]}) {national[3:6]}-{national[6:]}"
        elif country_code == '91' and len(national) == 10:
            return f"{national[:5]} {national[5:]}"
        elif country_code == '44' and len(national) >= 10:
            return f"0{national[:4]} {national[4:]}"
        elif country_code == '86' and len(national) == 11:
            return f"{national[:3]} {national[3:7]} {national[7:]}"
        
        return national
    
    def _detect_line_type(self, number: str, country_code: str) -> str:
        """Detect if number is mobile, landline, or VoIP"""
        if not country_code:
            return 'unknown'
        
        national = number[len(country_code):]
        
        # India
        if country_code == '91':
            if national and national[0] in '6789':
                return 'mobile'
            return 'landline'
        
        # UK
        if country_code == '44':
            if national and national[0] == '7':
                return 'mobile'
            return 'landline'
        
        # US/Canada
        if country_code == '1':
            return 'mobile/landline'
        
        # China
        if country_code == '86':
            if national and national[:2] in ['13', '14', '15', '16', '17', '18', '19']:
                return 'mobile'
            return 'landline'
        
        return 'unknown'
    
    def _is_toll_free(self, number: str) -> bool:
        """Check if number is toll-free"""
        toll_free_prefixes = ['1800', '1888', '1877', '1866', '1855', '1844', '1833', '800', '888', '877']
        return any(number.startswith(p) for p in toll_free_prefixes)
    
    def _perform_online_lookup(self, result: Dict):
        """Perform online lookups using multiple free APIs"""
        number = result['cleaned_number']
        country_code = result['number_info'].get('country_code', '')
        national = result['number_info'].get('national_number', '')
        
        # Try multiple free lookup services
        lookup_results = []
        
        # 1. NumLookupAPI (free)
        try:
            resp = self.http.get_json(f"https://api.numlookupapi.com/v1/validate/{number}")
            if resp and resp.get('valid'):
                if resp.get('carrier'):
                    result['carrier_info']['carrier'] = resp['carrier']
                if resp.get('line_type'):
                    result['carrier_info']['line_type'] = resp['line_type']
                if resp.get('location'):
                    result['location']['city'] = resp['location']
                lookup_results.append('numlookupapi')
        except:
            pass
        
        # 2. Abstract API Phone Validation
        try:
            resp = self.http.get_json(f"https://phonevalidation.abstractapi.com/v1/?phone={number}")
            if resp and resp.get('valid'):
                if resp.get('carrier'):
                    result['carrier_info']['carrier'] = result['carrier_info']['carrier'] or resp['carrier']
                if resp.get('type'):
                    result['carrier_info']['line_type'] = resp['type']
                if resp.get('location'):
                    result['location']['city'] = resp['location']
                lookup_results.append('abstractapi')
        except:
            pass
        
        # 3. For Indian numbers - enhanced carrier detection
        if country_code == '91' and national:
            carrier = self._get_indian_carrier(national)
            if carrier:
                result['carrier_info']['carrier'] = carrier
                result['location']['state'] = self._get_indian_state(national)
                lookup_results.append('indian_carrier_db')
        
        result['lookup_sources'].extend(lookup_results)
    
    def _get_indian_carrier(self, national: str) -> Optional[str]:
        """Get carrier for Indian mobile numbers"""
        if len(national) < 2:
            return None
        
        prefix = national[:2]
        
        # Jio prefixes
        jio_prefixes = ['61', '62', '63', '64', '65', '66', '67', '68', '69', '70', '71', '72', '73', '74', '75', '76', '77', '78', '79', '80', '81', '82', '83', '84', '85', '86', '87', '88', '89']
        
        # More accurate carrier mapping
        carrier_map = {
            '62': 'Jio', '63': 'Jio', '65': 'Jio', '66': 'Jio', '67': 'Jio', '68': 'Jio', '69': 'Jio',
            '70': 'Jio/BSNL', '71': 'BSNL', '72': 'Vodafone Idea', '73': 'BSNL/Airtel',
            '74': 'BSNL', '75': 'Vodafone Idea', '76': 'Vodafone Idea', '77': 'Airtel/BSNL',
            '78': 'Airtel/Jio', '79': 'Jio/BSNL', '80': 'BSNL/Jio', '81': 'Jio', '82': 'Airtel/Jio',
            '83': 'Jio', '84': 'Vodafone Idea', '85': 'Jio', '86': 'Vodafone Idea',
            '87': 'Jio', '88': 'Jio', '89': 'Jio', '90': 'Airtel', '91': 'Vodafone Idea',
            '92': 'Airtel', '93': 'Airtel', '94': 'Vodafone Idea', '95': 'Vodafone Idea',
            '96': 'Jio', '97': 'Airtel', '98': 'Airtel', '99': 'Airtel/BSNL',
        }
        
        return carrier_map.get(prefix)
    
    def _get_indian_state(self, national: str) -> Optional[str]:
        """Get state/circle for Indian mobile numbers based on prefix"""
        if len(national) < 4:
            return None
        
        # First 4 digits can indicate telecom circle
        prefix4 = national[:4]
        prefix3 = national[:3]
        
        # Common circle prefixes (simplified)
        circle_map = {
            '790': 'Bihar/Jharkhand', '791': 'Bihar/Jharkhand', '792': 'Bihar/Jharkhand', '793': 'Bihar/Jharkhand',
            '794': 'Bihar/Jharkhand', '795': 'North East', '796': 'North East', '797': 'North East',
            '800': 'Bihar/Jharkhand', '801': 'Bihar/Jharkhand', '802': 'Bihar/Jharkhand',
            '810': 'Bihar/Jharkhand', '811': 'Bihar/Jharkhand', '812': 'Bihar/Jharkhand',
            '900': 'Delhi/NCR', '901': 'Delhi/NCR', '902': 'Delhi/NCR',
            '981': 'Delhi/NCR', '982': 'Delhi/NCR', '983': 'Delhi/NCR',
            '984': 'Punjab', '985': 'Punjab', '986': 'Haryana',
            '987': 'UP West', '988': 'UP West', '989': 'UP East',
            '990': 'Maharashtra', '991': 'Maharashtra', '992': 'Gujarat',
            '993': 'Gujarat', '994': 'Tamil Nadu', '995': 'Tamil Nadu',
            '996': 'Karnataka', '997': 'Karnataka', '998': 'Andhra Pradesh',
            '999': 'Andhra Pradesh/Telangana',
        }
        
        return circle_map.get(prefix3)
    
    def _assess_risk(self, result: Dict):
        """Comprehensive spam/fraud risk assessment"""
        number = result['cleaned_number']
        spam_indicators = 0
        risk_factors = []
        
        # Check for suspicious patterns
        
        # 1. Repeated digits (like 9999999999)
        unique_digits = len(set(number))
        if unique_digits < 4:
            spam_indicators += 3
            risk_factors.append("Very few unique digits - suspicious pattern")
        elif unique_digits < 6:
            spam_indicators += 1
            risk_factors.append("Low digit variety")
        
        # 2. Sequential numbers
        if '123456' in number or '654321' in number or '012345' in number:
            spam_indicators += 2
            risk_factors.append("Sequential number pattern detected")
        
        # 3. Repeating patterns
        if len(number) >= 10:
            half = len(number) // 2
            if number[:half] == number[half:half*2]:
                spam_indicators += 2
                risk_factors.append("Repeating pattern detected")
        
        # 4. Toll-free numbers
        if result['carrier_info'].get('is_toll_free'):
            spam_indicators += 1
            risk_factors.append("Toll-free number - commonly used for telemarketing")
        
        # 5. VoIP numbers
        if result['carrier_info'].get('is_voip'):
            spam_indicators += 2
            risk_factors.append("VoIP number - can be used for anonymity")
        
        # 6. Very short numbers (potential premium rate)
        if len(number) < 10:
            spam_indicators += 1
            risk_factors.append("Short number - may be premium rate")
        
        # Calculate final scores
        spam_score = min(spam_indicators * 15, 100)
        result['risk_assessment']['spam_score'] = spam_score
        result['risk_assessment']['risk_factors'] = risk_factors
        
        if spam_score >= 60:
            result['risk_assessment']['fraud_risk'] = 'high'
            result['risk_assessment']['robocall_likelihood'] = 'high'
        elif spam_score >= 30:
            result['risk_assessment']['fraud_risk'] = 'medium'
            result['risk_assessment']['robocall_likelihood'] = 'medium'
        else:
            result['risk_assessment']['fraud_risk'] = 'low'
            result['risk_assessment']['robocall_likelihood'] = 'low'
    
    def _lookup_owner(self, result: Dict):
        """Lookup owner information using available sources"""
        number = result['cleaned_number']
        country_iso = result['location'].get('country_iso', 'IN')
        
        # Initialize owner info
        result['owner_info']['public_records'] = False
        result['owner_info']['name_confidence'] = 'not_available'
        
        # Generate social profile lookup URLs
        social_profiles = [
            {
                'platform': 'WhatsApp',
                'status': 'check_manually',
                'url': f'https://wa.me/{number}',
                'description': 'Click to check if number is on WhatsApp'
            },
            {
                'platform': 'Telegram',
                'status': 'check_manually', 
                'url': f'https://t.me/+{number}',
                'description': 'Click to check Telegram profile'
            },
            {
                'platform': 'Truecaller',
                'status': 'check_manually',
                'url': f'https://www.truecaller.com/search/{country_iso.lower()}/{number}',
                'description': 'Lookup caller ID and spam reports'
            },
            {
                'platform': 'Sync.me',
                'status': 'check_manually',
                'url': f'https://sync.me/search/?number=%2B{number}',
                'description': 'Reverse phone lookup'
            },
            {
                'platform': 'CallerID Test',
                'status': 'check_manually',
                'url': f'https://calleridtest.com/results/?phone={number}',
                'description': 'Caller ID lookup service'
            },
        ]
        
        # Add country-specific lookups
        if country_iso == 'IN':
            social_profiles.append({
                'platform': 'FindAndTrace',
                'status': 'check_manually',
                'url': f'https://www.findandtrace.com/trace-mobile-number-location/{result["number_info"].get("national_number", number)}',
                'description': 'Indian mobile number tracker'
            })
        
        result['owner_info']['social_profiles'] = social_profiles
        result['owner_info']['lookup_instructions'] = [
            "Use Truecaller app for best results",
            "Check WhatsApp profile picture and status",
            "Search the number on Google with quotes",
            "Check social media platforms manually"
        ]
        
# ═══════════════════════════════════════════════════════════════════════════════
# HASH INTELLIGENCE - Hash Analysis & Lookup
# ═══════════════════════════════════════════════════════════════════════════════

class HashIntel:
    """Hash intelligence and malware lookup"""
    
    HASH_TYPES = {
        32: 'MD5',
        40: 'SHA1',
        64: 'SHA256',
        128: 'SHA512',
        56: 'SHA224',
        96: 'SHA384',
    }
    
    def __init__(self, http_client: HTTPClient):
        self.http = http_client
    
    def analyze(self, hash_str: str) -> Dict:
        """Analyze hash"""
        hash_str = hash_str.lower().strip()
        is_valid, hash_type = Validators.is_valid_hash(hash_str)
        
        result = {
            'hash': hash_str,
            'valid': is_valid,
            'type': hash_type,
            'length': len(hash_str),
            'algorithm': self.HASH_TYPES.get(len(hash_str), 'unknown'),
            'malware_match': False,
            'malware_info': None,
            'virustotal': None,
            'found_in_databases': [],
            'file_info': None,
            'threat_level': 'unknown',
            'first_seen': None,
            'last_seen': None,
            'detection_ratio': None
        }
        
        if not is_valid:
            return result
        
        # Check VirusTotal (public API)
        vt_result = self._check_virustotal(hash_str)
        if vt_result:
            result['virustotal'] = vt_result
            result['malware_match'] = vt_result.get('positives', 0) > 0
            result['detection_ratio'] = f"{vt_result.get('positives', 0)}/{vt_result.get('total', 0)}"
            
            if vt_result.get('positives', 0) > 10:
                result['threat_level'] = 'high'
            elif vt_result.get('positives', 0) > 0:
                result['threat_level'] = 'medium'
            else:
                result['threat_level'] = 'clean'
        
        # Check MalwareBazaar
        mb_result = self._check_malwarebazaar(hash_str)
        if mb_result:
            result['malware_info'] = mb_result
            result['malware_match'] = True
            result['found_in_databases'].append('MalwareBazaar')
        
        # Check other databases
        result['found_in_databases'].extend(self._check_hash_databases(hash_str))
        
        return result
    
    def _check_virustotal(self, hash_str: str) -> Optional[Dict]:
        """Check hash on VirusTotal (requires API key for full results)"""
        # Public API endpoint
        try:
            url = f"https://www.virustotal.com/vtapi/v2/file/report"
            # Note: Requires API key for actual results
            # This is a placeholder for the structure
            return None
        except:
            return None
    
    def _check_malwarebazaar(self, hash_str: str) -> Optional[Dict]:
        """Check hash on MalwareBazaar"""
        try:
            url = "https://mb-api.abuse.ch/api/v1/"
            data = {'query': 'get_info', 'hash': hash_str}
            resp = self.http.post(url, data=data)
            
            if resp and resp.status_code == 200:
                result = resp.json()
                if result.get('query_status') == 'ok':
                    return result.get('data', [{}])[0]
        except:
            pass
        return None
    
    def _check_hash_databases(self, hash_str: str) -> List[str]:
        """Check hash against various databases"""
        found = []
        
        # Check Hybrid Analysis
        try:
            url = f"https://www.hybrid-analysis.com/api/v2/search/hash"
            # Requires API key
        except:
            pass
        
        return found
    
    def calculate_hashes(self, text: str) -> Dict[str, str]:
        """Calculate multiple hash types for text"""
        data = text.encode('utf-8')
        return {
            'MD5': hashlib.md5(data).hexdigest(),
            'SHA1': hashlib.sha1(data).hexdigest(),
            'SHA224': hashlib.sha224(data).hexdigest(),
            'SHA256': hashlib.sha256(data).hexdigest(),
            'SHA384': hashlib.sha384(data).hexdigest(),
            'SHA512': hashlib.sha512(data).hexdigest(),
            'BLAKE2b': hashlib.blake2b(data).hexdigest(),
            'BLAKE2s': hashlib.blake2s(data).hexdigest(),
        }
    
    def calculate_file_hashes(self, filepath: str) -> Dict[str, str]:
        """Calculate hashes for a file"""
        hashes = {
            'MD5': hashlib.md5(),
            'SHA1': hashlib.sha1(),
            'SHA256': hashlib.sha256(),
            'SHA512': hashlib.sha512(),
            'BLAKE2b': hashlib.blake2b(),
        }
        
        try:
            file_size = os.path.getsize(filepath)
            
            with open(filepath, 'rb') as f:
                for chunk in iter(lambda: f.read(65536), b''):
                    for h in hashes.values():
                        h.update(chunk)
            
            result = {name: h.hexdigest() for name, h in hashes.items()}
            result['file_size'] = file_size
            result['file_name'] = os.path.basename(filepath)
            return result
        except Exception as e:
            return {'error': str(e)}


# ═══════════════════════════════════════════════════════════════════════════════
# URL INTELLIGENCE - Advanced URL Analysis
# ═══════════════════════════════════════════════════════════════════════════════

class URLIntel:
    """Advanced URL intelligence and analysis"""
    
    SHORTENERS = {
        'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'v.gd',
        'buff.ly', 'adf.ly', 'j.mp', 'tr.im', 'cli.gs', 'short.to', 'budurl.com',
        'ping.fm', 'post.ly', 'just.as', 'bkite.com', 'snipr.com', 'fic.kr',
        'loopt.us', 'doiop.com', 'short.ie', 'kl.am', 'wp.me', 'rubyurl.com',
        'om.ly', 'to.ly', 'bit.do', 'lnkd.in', 'db.tt', 'qr.ae', 'cur.lv',
        'ity.im', 'q.gs', 'po.st', 'bc.vc', 'twitthis.com', 'u.to', 'j.gs',
        'rb.gy', 'cutt.ly', 'shorturl.at', 'rebrand.ly', 'bl.ink', 'tiny.cc',
        'yourls.org', 'mcaf.ee', 'soo.gd', 'x.co', 'su.pr', 'twurl.nl'
    }
    
    PHISHING_KEYWORDS = [
        'login', 'signin', 'sign-in', 'account', 'verify', 'verification',
        'secure', 'security', 'update', 'confirm', 'banking', 'bank',
        'paypal', 'amazon', 'apple', 'microsoft', 'google', 'facebook',
        'instagram', 'netflix', 'ebay', 'wallet', 'crypto', 'password',
        'credential', 'suspended', 'locked', 'unusual', 'activity'
    ]
    
    SUSPICIOUS_TLDS = [
        '.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', '.work', '.click',
        '.link', '.info', '.online', '.site', '.website', '.space', '.pw',
        '.cc', '.ws', '.biz', '.buzz', '.cam', '.download', '.stream'
    ]
    
    def __init__(self, http_client: HTTPClient, domain_intel: 'DomainIntel'):
        self.http = http_client
        self.domain_intel = domain_intel
    
    def analyze(self, url: str) -> Dict:
        """Comprehensive URL analysis"""
        result = {
            'url': url,
            'valid': Validators.is_valid_url(url),
            'parsed': None,
            'is_shortened': False,
            'is_encoded': False,
            'final_url': None,
            'redirect_chain': [],
            'redirect_count': 0,
            'domain_info': None,
            'status_code': None,
            'content_type': None,
            'content_length': None,
            'server': None,
            'ssl_info': None,
            'response_time': None,
            'threat_indicators': [],
            'threat_score': 0,
            'phishing_probability': 0,
            'safe_browsing': None,
            'screenshot_available': False,
            'technologies': [],
            'headers': {},
            'cookies': [],
        }
        
        if not result['valid']:
            return result
        
        # Parse URL
        parsed = urllib.parse.urlparse(url)
        result['parsed'] = {
            'scheme': parsed.scheme,
            'domain': parsed.netloc,
            'path': parsed.path,
            'params': parsed.params,
            'query': parsed.query,
            'fragment': parsed.fragment,
            'port': parsed.port,
            'username': parsed.username,
            'password': parsed.password
        }
        
        # Check for URL encoding
        result['is_encoded'] = '%' in url
        
        # Check if shortened
        domain = parsed.netloc.lower()
        result['is_shortened'] = any(s in domain for s in self.SHORTENERS)
        
        # Follow redirects
        result['redirect_chain'], result['final_url'] = self._follow_redirects(url)
        result['redirect_count'] = len(result['redirect_chain'])
        
        # Get response info
        try:
            start_time = time.time()
            resp = self.http.get(url)
            result['response_time'] = round(time.time() - start_time, 3)
            
            if resp:
                result['status_code'] = resp.status_code
                result['content_type'] = resp.headers.get('Content-Type')
                result['content_length'] = resp.headers.get('Content-Length')
                result['server'] = resp.headers.get('Server')
                result['headers'] = dict(resp.headers)
                
                # Get cookies
                result['cookies'] = [
                    {'name': c.name, 'domain': c.domain, 'secure': c.secure}
                    for c in resp.cookies
                ]
        except:
            pass
        
        # SSL check
        if parsed.scheme == 'https':
            result['ssl_info'] = self.domain_intel._get_ssl_info(parsed.netloc)
        
        # Threat analysis
        result['threat_indicators'] = self._analyze_threats(url, result)
        result['threat_score'] = self._calculate_threat_score(result)
        result['phishing_probability'] = self._calculate_phishing_probability(url, result)
        
        return result
    
    def _follow_redirects(self, url: str, max_redirects: int = 15) -> Tuple[List[Dict], str]:
        """Follow URL redirects and track chain"""
        redirects = []
        current_url = url
        visited = set()
        
        for i in range(max_redirects):
            if current_url in visited:
                break
            visited.add(current_url)
            
            try:
                resp = self.http.session.head(
                    current_url, 
                    allow_redirects=False, 
                    timeout=10,
                    headers={'User-Agent': 'Mozilla/5.0'}
                )
                
                if resp.status_code in [301, 302, 303, 307, 308]:
                    next_url = resp.headers.get('Location')
                    if next_url:
                        if not next_url.startswith('http'):
                            next_url = urllib.parse.urljoin(current_url, next_url)
                        
                        redirects.append({
                            'from': current_url,
                            'to': next_url,
                            'status_code': resp.status_code,
                            'type': {301: 'permanent', 302: 'temporary', 303: 'see_other',
                                    307: 'temporary', 308: 'permanent'}.get(resp.status_code, 'unknown')
                        })
                        current_url = next_url
                    else:
                        break
                else:
                    break
            except:
                break
        
        return redirects, current_url
    
    def _analyze_threats(self, url: str, analysis: Dict) -> List[Dict]:
        """Analyze URL for threat indicators"""
        indicators = []
        url_lower = url.lower()
        parsed = analysis.get('parsed', {})
        domain = parsed.get('domain', '')
        
        # IP address instead of domain
        if re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', domain):
            indicators.append({
                'type': 'IP_ADDRESS_URL',
                'severity': 'high',
                'description': 'URL uses IP address instead of domain name'
            })
        
        # Credentials in URL
        if parsed.get('username') or parsed.get('password'):
            indicators.append({
                'type': 'CREDENTIALS_IN_URL',
                'severity': 'critical',
                'description': 'URL contains embedded credentials'
            })
        
        # @ symbol (credential phishing)
        if '@' in url and not parsed.get('username'):
            indicators.append({
                'type': 'DECEPTIVE_URL',
                'severity': 'high',
                'description': 'URL contains @ symbol (possible phishing)'
            })
        
        # Excessive subdomains
        subdomain_count = domain.count('.')
        if subdomain_count > 4:
            indicators.append({
                'type': 'EXCESSIVE_SUBDOMAINS',
                'severity': 'medium',
                'description': f'URL has {subdomain_count} subdomain levels'
            })
        
        # Very long URL
        if len(url) > 200:
            indicators.append({
                'type': 'LONG_URL',
                'severity': 'low',
                'description': f'Unusually long URL ({len(url)} characters)'
            })
        
        # URL shortener
        if analysis.get('is_shortened'):
            indicators.append({
                'type': 'URL_SHORTENER',
                'severity': 'medium',
                'description': 'URL uses shortening service (destination hidden)'
            })
        
        # Multiple redirects
        if analysis.get('redirect_count', 0) > 3:
            indicators.append({
                'type': 'MULTIPLE_REDIRECTS',
                'severity': 'medium',
                'description': f'URL has {analysis["redirect_count"]} redirects'
            })
        
        # Suspicious TLD
        for tld in self.SUSPICIOUS_TLDS:
            if domain.endswith(tld):
                indicators.append({
                    'type': 'SUSPICIOUS_TLD',
                    'severity': 'medium',
                    'description': f'Domain uses suspicious TLD: {tld}'
                })
                break
        
        # Phishing keywords
        for keyword in self.PHISHING_KEYWORDS:
            if keyword in url_lower and keyword not in domain.lower():
                indicators.append({
                    'type': 'PHISHING_KEYWORD',
                    'severity': 'medium',
                    'description': f'URL contains suspicious keyword: {keyword}'
                })
                break
        
        # Homograph attack detection
        if self._detect_homograph(domain):
            indicators.append({
                'type': 'HOMOGRAPH_ATTACK',
                'severity': 'critical',
                'description': 'Domain may use lookalike characters (IDN homograph)'
            })
        
        # Data URI
        if url_lower.startswith('data:'):
            indicators.append({
                'type': 'DATA_URI',
                'severity': 'high',
                'description': 'URL is a data URI (may contain malicious content)'
            })
        
        # JavaScript URI
        if url_lower.startswith('javascript:'):
            indicators.append({
                'type': 'JAVASCRIPT_URI',
                'severity': 'critical',
                'description': 'URL contains JavaScript code'
            })
        
        return indicators
    
    def _detect_homograph(self, domain: str) -> bool:
        """Detect potential IDN homograph attacks"""
        # Check for mixed scripts
        try:
            ascii_domain = domain.encode('ascii')
            return False
        except UnicodeEncodeError:
            # Contains non-ASCII characters
            return True
    
    def _calculate_threat_score(self, analysis: Dict) -> int:
        """Calculate overall threat score (0-100)"""
        score = 0
        
        severity_scores = {
            'critical': 30,
            'high': 20,
            'medium': 10,
            'low': 5
        }
        
        for indicator in analysis.get('threat_indicators', []):
            score += severity_scores.get(indicator.get('severity', 'low'), 5)
        
        return min(100, score)
    
    def _calculate_phishing_probability(self, url: str, analysis: Dict) -> float:
        """Calculate phishing probability (0-1)"""
        score = 0.0
        
        # Factors that increase phishing probability
        if analysis.get('is_shortened'):
            score += 0.15
        
        if analysis.get('redirect_count', 0) > 2:
            score += 0.1
        
        parsed = analysis.get('parsed', {})
        domain = parsed.get('domain', '')
        
        # Brand impersonation check
        brands = ['paypal', 'amazon', 'apple', 'microsoft', 'google', 'facebook', 
                 'netflix', 'bank', 'secure', 'login']
        for brand in brands:
            if brand in domain.lower() and not domain.endswith(f'{brand}.com'):
                score += 0.25
                break
        
        # Suspicious TLD
        for tld in self.SUSPICIOUS_TLDS:
            if domain.endswith(tld):
                score += 0.15
                break
        
        # Threat indicators
        for indicator in analysis.get('threat_indicators', []):
            if indicator.get('severity') == 'critical':
                score += 0.2
            elif indicator.get('severity') == 'high':
                score += 0.1
        
        return min(1.0, score)


# ═══════════════════════════════════════════════════════════════════════════════
# IMAGE OSINT - Image Metadata Extraction
# ═══════════════════════════════════════════════════════════════════════════════

class ImageIntel:
    """Image OSINT - EXIF extraction and analysis"""
    
    def __init__(self, http_client: HTTPClient):
        self.http = http_client
    
    def analyze(self, filepath: str) -> ImageInfo:
        """Analyze image for OSINT data"""
        info = ImageInfo(
            filepath=filepath,
            filename=os.path.basename(filepath)
        )
        
        if not os.path.exists(filepath):
            return info
        
        info.file_size = os.path.getsize(filepath)
        
        # Calculate hashes
        info.hashes = self._calculate_hashes(filepath)
        
        if not HAS_PIL:
            return info
        
        try:
            with Image.open(filepath) as img:
                info.format = img.format
                info.mode = img.mode
                info.width, info.height = img.size
                
                # Extract EXIF data
                exif_data = img._getexif()
                if exif_data:
                    info.exif_data = self._parse_exif(exif_data)
                    
                    # Extract specific fields
                    info.camera_make = info.exif_data.get('Make')
                    info.camera_model = info.exif_data.get('Model')
                    info.software = info.exif_data.get('Software')
                    info.datetime_original = info.exif_data.get('DateTimeOriginal')
                    info.datetime_digitized = info.exif_data.get('DateTimeDigitized')
                    info.orientation = info.exif_data.get('Orientation')
                    info.flash_used = bool(info.exif_data.get('Flash'))
                    info.focal_length = info.exif_data.get('FocalLength')
                    info.exposure_time = info.exif_data.get('ExposureTime')
                    info.aperture = info.exif_data.get('FNumber')
                    info.iso = info.exif_data.get('ISOSpeedRatings')
                    
                    # Extract GPS coordinates
                    info.gps_coordinates = self._extract_gps(exif_data)
                
                # Check for hidden data
                info.hidden_data = self._check_hidden_data(filepath, img)
                
        except Exception as e:
            logger.debug(f"Image analysis failed: {e}")
        
        return info
    
    def _parse_exif(self, exif_data: Dict) -> Dict:
        """Parse EXIF data into readable format"""
        parsed = {}
        
        for tag_id, value in exif_data.items():
            tag = TAGS.get(tag_id, tag_id)
            
            # Handle bytes
            if isinstance(value, bytes):
                try:
                    value = value.decode('utf-8', errors='ignore')
                except:
                    value = str(value)
            
            parsed[tag] = value
        
        return parsed
    
    def _extract_gps(self, exif_data: Dict) -> Optional[Dict]:
        """Extract GPS coordinates from EXIF"""
        gps_info = exif_data.get(34853)  # GPSInfo tag
        
        if not gps_info:
            return None
        
        def convert_to_degrees(value):
            """Convert GPS coordinates to degrees"""
            try:
                d = float(value[0])
                m = float(value[1])
                s = float(value[2])
                return d + (m / 60.0) + (s / 3600.0)
            except:
                return None
        
        try:
            gps_data = {}
            
            for key in gps_info:
                tag = GPSTAGS.get(key, key)
                gps_data[tag] = gps_info[key]
            
            lat = convert_to_degrees(gps_data.get('GPSLatitude'))
            lon = convert_to_degrees(gps_data.get('GPSLongitude'))
            
            if lat and lon:
                if gps_data.get('GPSLatitudeRef') == 'S':
                    lat = -lat
                if gps_data.get('GPSLongitudeRef') == 'W':
                    lon = -lon
                
                return {
                    'latitude': lat,
                    'longitude': lon,
                    'altitude': gps_data.get('GPSAltitude'),
                    'timestamp': gps_data.get('GPSTimeStamp'),
                    'google_maps_url': f"https://www.google.com/maps?q={lat},{lon}",
                    'osm_url': f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}"
                }
        except:
            pass
        
        return None
    
    def _calculate_hashes(self, filepath: str) -> Dict[str, str]:
        """Calculate file hashes"""
        hashes = {}
        
        try:
            with open(filepath, 'rb') as f:
                data = f.read()
                hashes['MD5'] = hashlib.md5(data).hexdigest()
                hashes['SHA1'] = hashlib.sha1(data).hexdigest()
                hashes['SHA256'] = hashlib.sha256(data).hexdigest()
        except:
            pass
        
        return hashes
    
    def _check_hidden_data(self, filepath: str, img: 'Image') -> List[str]:
        """Check for hidden data in image"""
        hidden = []
        
        # Check for appended data after image
        try:
            with open(filepath, 'rb') as f:
                data = f.read()
                
                # Check for ZIP signature after image
                if b'PK\x03\x04' in data[100:]:
                    hidden.append("Possible ZIP file appended to image")
                
                # Check for RAR signature
                if b'Rar!' in data[100:]:
                    hidden.append("Possible RAR file appended to image")
                
                # Check for text after image
                if img.format == 'JPEG':
                    # Find end of JPEG
                    end_marker = data.rfind(b'\xff\xd9')
                    if end_marker != -1 and end_marker < len(data) - 2:
                        extra_data = data[end_marker + 2:]
                        if len(extra_data) > 10:
                            hidden.append(f"Extra data after JPEG end marker ({len(extra_data)} bytes)")
        except:
            pass
        
        return hidden
    
    def analyze_from_url(self, url: str) -> ImageInfo:
        """Download and analyze image from URL"""
        temp_path = None
        try:
            # Download to temp file
            temp_path = tempfile.mktemp(suffix='.img')
            if self.http.download_file(url, temp_path):
                info = self.analyze(temp_path)
                info.filepath = url
                return info
        finally:
            if temp_path and os.path.exists(temp_path):
                os.remove(temp_path)
        
        return ImageInfo(filepath=url, filename=os.path.basename(url))


# ═══════════════════════════════════════════════════════════════════════════════
# CRYPTOCURRENCY INTELLIGENCE - Blockchain Analysis
# ═══════════════════════════════════════════════════════════════════════════════

class CryptoIntel:
    """Cryptocurrency address intelligence"""
    
    def __init__(self, http_client: HTTPClient):
        self.http = http_client
    
    def analyze(self, address: str) -> CryptoAddressInfo:
        """Analyze cryptocurrency address"""
        info = CryptoAddressInfo(address=address)
        
        # Detect currency type
        if Validators.is_valid_btc_address(address):
            info.currency = 'Bitcoin'
            info.is_valid = True
            self._analyze_bitcoin(address, info)
        elif Validators.is_valid_eth_address(address):
            info.currency = 'Ethereum'
            info.is_valid = True
            self._analyze_ethereum(address, info)
        else:
            info.currency = 'Unknown'
            info.is_valid = False
        
        return info
    
    def _analyze_bitcoin(self, address: str, info: CryptoAddressInfo):
        """Analyze Bitcoin address"""
        # Use blockchain.info API
        try:
            url = f"https://blockchain.info/rawaddr/{address}"
            data = self.http.get_json(url)
            
            if data:
                info.balance = data.get('final_balance', 0) / 100000000  # Satoshi to BTC
                info.total_received = data.get('total_received', 0) / 100000000
                info.total_sent = data.get('total_sent', 0) / 100000000
                info.transaction_count = data.get('n_tx', 0)
                
                # Get first and last transaction times
                txs = data.get('txs', [])
                if txs:
                    times = [tx.get('time', 0) for tx in txs if tx.get('time')]
                    if times:
                        info.first_seen = datetime.fromtimestamp(min(times)).isoformat()
                        info.last_seen = datetime.fromtimestamp(max(times)).isoformat()
        except Exception as e:
            logger.debug(f"Bitcoin analysis failed: {e}")
        
        # Check for known labels
        self._check_address_labels(address, info)
    
    def _analyze_ethereum(self, address: str, info: CryptoAddressInfo):
        """Analyze Ethereum address"""
        # Use Etherscan API (requires API key for full features)
        try:
            url = f"https://api.etherscan.io/api?module=account&action=balance&address={address}&tag=latest"
            data = self.http.get_json(url)
            
            if data and data.get('status') == '1':
                balance_wei = int(data.get('result', 0))
                info.balance = balance_wei / 1e18  # Wei to ETH
            
            # Get transaction count
            url = f"https://api.etherscan.io/api?module=account&action=txlist&address={address}&startblock=0&endblock=99999999&sort=asc"
            data = self.http.get_json(url)
            
            if data and data.get('status') == '1':
                txs = data.get('result', [])
                info.transaction_count = len(txs)
                
                if txs:
                    info.first_seen = datetime.fromtimestamp(int(txs[0].get('timeStamp', 0))).isoformat()
                    info.last_seen = datetime.fromtimestamp(int(txs[-1].get('timeStamp', 0))).isoformat()
        except Exception as e:
            logger.debug(f"Ethereum analysis failed: {e}")
        
        self._check_address_labels(address, info)
    
    def _check_address_labels(self, address: str, info: CryptoAddressInfo):
        """Check for known address labels"""
        # Known exchange addresses (simplified)
        exchange_patterns = {
            'Binance': ['bnb', 'binance'],
            'Coinbase': ['coinbase'],
            'Kraken': ['kraken'],
            'Bitfinex': ['bitfinex'],
        }
        
        # This would normally query a database of known addresses
        # For now, we'll use heuristics
        
        # High transaction count might indicate exchange
        if info.transaction_count > 10000:
            info.labels.append('High Activity')
            info.is_exchange = True
        
        # Calculate risk score
        info.risk_score = self._calculate_risk_score(info)
    
    def _calculate_risk_score(self, info: CryptoAddressInfo) -> int:
        """Calculate address risk score"""
        score = 0
        
        if info.is_mixer:
            score += 50
        if info.is_gambling:
            score += 30
        if info.is_scam:
            score += 80
        if info.transaction_count > 10000:
            score += 10  # High activity
        
        return min(100, score)


# ═══════════════════════════════════════════════════════════════════════════════
# SOCIAL DEEP SCAN - Advanced Social Media Analysis
# ═══════════════════════════════════════════════════════════════════════════════

class SocialDeepScan:
    """Deep social media profile analysis"""
    
    PLATFORMS = {
        'twitter': {'url': 'https://twitter.com/{username}', 'api': 'https://api.twitter.com'},
        'instagram': {'url': 'https://instagram.com/{username}', 'api': None},
        'facebook': {'url': 'https://facebook.com/{username}', 'api': None},
        'linkedin': {'url': 'https://linkedin.com/in/{username}', 'api': None},
        'tiktok': {'url': 'https://tiktok.com/@{username}', 'api': None},
        'youtube': {'url': 'https://youtube.com/@{username}', 'api': None},
        'reddit': {'url': 'https://reddit.com/user/{username}', 'api': 'https://www.reddit.com/user/{username}/about.json'},
        'github': {'url': 'https://github.com/{username}', 'api': 'https://api.github.com/users/{username}'},
        'pinterest': {'url': 'https://pinterest.com/{username}', 'api': None},
        'tumblr': {'url': 'https://{username}.tumblr.com', 'api': None},
    }
    
    def __init__(self, http_client: HTTPClient):
        self.http = http_client
    
    def analyze(self, username: str) -> Dict:
        """Deep analysis of social media presence"""
        result = {
            'username': username,
            'profiles_found': [],
            'profiles_not_found': [],
            'total_followers': 0,
            'total_following': 0,
            'activity_score': 0,
            'influence_score': 0,
            'profile_data': {},
            'cross_platform_links': [],
            'email_patterns': [],
            'possible_real_name': None,
            'location_hints': [],
            'interests': [],
            'analysis_timestamp': time.time()
        }
        
        # Check each platform
        for platform, config in self.PLATFORMS.items():
            profile_data = self._check_platform(username, platform, config)
            if profile_data.get('exists'):
                result['profiles_found'].append(platform)
                result['profile_data'][platform] = profile_data
                
                # Aggregate data
                result['total_followers'] += profile_data.get('followers', 0)
                result['total_following'] += profile_data.get('following', 0)
            else:
                result['profiles_not_found'].append(platform)
        
        # Calculate scores
        result['activity_score'] = self._calculate_activity_score(result)
        result['influence_score'] = self._calculate_influence_score(result)
        
        return result
    
    def _check_platform(self, username: str, platform: str, config: Dict) -> Dict:
        """Check a specific platform"""
        data = {'platform': platform, 'exists': False, 'url': config['url'].format(username=username)}
        
        # Try API first if available
        if config.get('api'):
            try:
                api_url = config['api'].format(username=username)
                resp = self.http.get_json(api_url)
                if resp:
                    data['exists'] = True
                    data['followers'] = resp.get('followers_count') or resp.get('followers') or 0
                    data['following'] = resp.get('following_count') or resp.get('following') or 0
                    data['name'] = resp.get('name') or resp.get('display_name')
                    data['bio'] = resp.get('bio') or resp.get('description')
                    data['location'] = resp.get('location')
                    data['created'] = resp.get('created_at') or resp.get('created')
                    return data
            except:
                pass
        
        # Fallback to HTTP check
        try:
            resp = self.http.get(data['url'])
            if resp and resp.status_code == 200:
                data['exists'] = True
        except:
            pass
        
        return data
    
    def _calculate_activity_score(self, result: Dict) -> int:
        """Calculate activity score based on presence"""
        found = len(result['profiles_found'])
        total = len(self.PLATFORMS)
        return int((found / total) * 100)
    
    def _calculate_influence_score(self, result: Dict) -> int:
        """Calculate influence score based on followers"""
        followers = result['total_followers']
        if followers > 1000000:
            return 100
        elif followers > 100000:
            return 80
        elif followers > 10000:
            return 60
        elif followers > 1000:
            return 40
        elif followers > 100:
            return 20
        return 10


# ═══════════════════════════════════════════════════════════════════════════════
# DOCUMENT INTELLIGENCE - PDF/Office Metadata Extraction
# ═══════════════════════════════════════════════════════════════════════════════

class DocumentIntel:
    """Document metadata extraction and analysis"""
    
    def __init__(self, http_client: HTTPClient):
        self.http = http_client
    
    def analyze_url(self, url: str) -> Dict:
        """Analyze document from URL"""
        result = {
            'url': url,
            'filename': None,
            'file_type': None,
            'file_size': None,
            'metadata': {},
            'author': None,
            'creator': None,
            'creation_date': None,
            'modification_date': None,
            'producer': None,
            'title': None,
            'subject': None,
            'keywords': [],
            'page_count': None,
            'has_embedded_files': False,
            'has_javascript': False,
            'has_forms': False,
            'risk_indicators': [],
            'analysis_timestamp': time.time()
        }
        
        # Extract filename from URL
        from urllib.parse import urlparse
        parsed = urlparse(url)
        result['filename'] = parsed.path.split('/')[-1] if parsed.path else None
        
        # Detect file type
        if result['filename']:
            ext = result['filename'].split('.')[-1].lower() if '.' in result['filename'] else None
            result['file_type'] = self._get_file_type(ext)
        
        # Try to get headers
        try:
            resp = self.http.session.head(url, timeout=10)
            if resp:
                result['file_size'] = resp.headers.get('Content-Length')
                content_type = resp.headers.get('Content-Type', '')
                if 'pdf' in content_type:
                    result['file_type'] = 'PDF'
                elif 'word' in content_type or 'document' in content_type:
                    result['file_type'] = 'Word Document'
                elif 'excel' in content_type or 'spreadsheet' in content_type:
                    result['file_type'] = 'Excel Spreadsheet'
        except:
            pass
        
        return result
    
    def analyze_file(self, filepath: str) -> Dict:
        """Analyze local document file"""
        result = {
            'filepath': filepath,
            'filename': os.path.basename(filepath),
            'file_type': None,
            'file_size': None,
            'metadata': {},
            'author': None,
            'creation_date': None,
            'modification_date': None,
            'risk_indicators': [],
            'hashes': {},
            'analysis_timestamp': time.time()
        }
        
        if not os.path.exists(filepath):
            result['error'] = 'File not found'
            return result
        
        # Get file info
        stat = os.stat(filepath)
        result['file_size'] = stat.st_size
        result['modification_date'] = datetime.fromtimestamp(stat.st_mtime).isoformat()
        
        # Calculate hashes
        result['hashes'] = self._calculate_file_hashes(filepath)
        
        # Detect file type
        ext = filepath.split('.')[-1].lower() if '.' in filepath else None
        result['file_type'] = self._get_file_type(ext)
        
        return result
    
    def _get_file_type(self, ext: str) -> str:
        """Get file type from extension"""
        types = {
            'pdf': 'PDF Document',
            'doc': 'Word Document (Legacy)',
            'docx': 'Word Document',
            'xls': 'Excel Spreadsheet (Legacy)',
            'xlsx': 'Excel Spreadsheet',
            'ppt': 'PowerPoint (Legacy)',
            'pptx': 'PowerPoint',
            'odt': 'OpenDocument Text',
            'ods': 'OpenDocument Spreadsheet',
            'rtf': 'Rich Text Format',
            'txt': 'Plain Text',
        }
        return types.get(ext, 'Unknown')
    
    def _calculate_file_hashes(self, filepath: str) -> Dict:
        """Calculate file hashes"""
        hashes = {}
        try:
            with open(filepath, 'rb') as f:
                data = f.read()
                hashes['md5'] = hashlib.md5(data).hexdigest()
                hashes['sha1'] = hashlib.sha1(data).hexdigest()
                hashes['sha256'] = hashlib.sha256(data).hexdigest()
        except:
            pass
        return hashes


# ═══════════════════════════════════════════════════════════════════════════════
# NETWORK RECONNAISSANCE - Port Scanning & Service Detection
# ═══════════════════════════════════════════════════════════════════════════════

class NetworkRecon:
    """Advanced network reconnaissance"""
    
    COMMON_PORTS = {
        21: ('FTP', 'File Transfer Protocol'),
        22: ('SSH', 'Secure Shell'),
        23: ('Telnet', 'Telnet Protocol'),
        25: ('SMTP', 'Simple Mail Transfer'),
        53: ('DNS', 'Domain Name System'),
        80: ('HTTP', 'Web Server'),
        110: ('POP3', 'Post Office Protocol'),
        143: ('IMAP', 'Internet Message Access'),
        443: ('HTTPS', 'Secure Web Server'),
        445: ('SMB', 'Server Message Block'),
        993: ('IMAPS', 'Secure IMAP'),
        995: ('POP3S', 'Secure POP3'),
        1433: ('MSSQL', 'Microsoft SQL Server'),
        1521: ('Oracle', 'Oracle Database'),
        3306: ('MySQL', 'MySQL Database'),
        3389: ('RDP', 'Remote Desktop'),
        5432: ('PostgreSQL', 'PostgreSQL Database'),
        5900: ('VNC', 'Virtual Network Computing'),
        6379: ('Redis', 'Redis Database'),
        8080: ('HTTP-Alt', 'Alternative HTTP'),
        8443: ('HTTPS-Alt', 'Alternative HTTPS'),
        27017: ('MongoDB', 'MongoDB Database'),
    }
    
    def __init__(self, http_client: HTTPClient):
        self.http = http_client
    
    def scan(self, target: str, ports: List[int] = None, timeout: float = 1.0) -> Dict:
        """Perform network reconnaissance"""
        result = {
            'target': target,
            'ip_address': None,
            'hostname': None,
            'open_ports': [],
            'closed_ports': [],
            'filtered_ports': [],
            'services': {},
            'os_guess': None,
            'scan_time': 0,
            'total_ports_scanned': 0,
            'analysis_timestamp': time.time()
        }
        
        start_time = time.time()
        
        # Resolve hostname
        try:
            result['ip_address'] = socket.gethostbyname(target)
            result['hostname'] = target if not Validators.is_valid_ip(target) else None
        except:
            result['error'] = 'Could not resolve hostname'
            return result
        
        # Default ports to scan
        if ports is None:
            ports = list(self.COMMON_PORTS.keys())
        
        result['total_ports_scanned'] = len(ports)
        
        # Scan ports
        def scan_port(port: int) -> Dict:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(timeout)
                conn_result = sock.connect_ex((result['ip_address'], port))
                sock.close()
                
                if conn_result == 0:
                    service_info = self.COMMON_PORTS.get(port, ('Unknown', 'Unknown Service'))
                    return {'port': port, 'state': 'open', 'service': service_info[0], 'description': service_info[1]}
                else:
                    return {'port': port, 'state': 'closed'}
            except socket.timeout:
                return {'port': port, 'state': 'filtered'}
            except:
                return {'port': port, 'state': 'error'}
        
        # Parallel scanning
        with ThreadPoolExecutor(max_workers=50) as executor:
            futures = {executor.submit(scan_port, port): port for port in ports}
            for future in as_completed(futures):
                port_result = future.result()
                if port_result['state'] == 'open':
                    result['open_ports'].append(port_result['port'])
                    result['services'][port_result['port']] = {
                        'service': port_result['service'],
                        'description': port_result['description']
                    }
                elif port_result['state'] == 'filtered':
                    result['filtered_ports'].append(port_result['port'])
                else:
                    result['closed_ports'].append(port_result['port'])
        
        result['scan_time'] = time.time() - start_time
        result['open_ports'].sort()
        
        # OS fingerprinting guess based on open ports
        result['os_guess'] = self._guess_os(result['open_ports'])
        
        return result
    
    def _guess_os(self, open_ports: List[int]) -> str:
        """Guess OS based on open ports"""
        if 3389 in open_ports or 445 in open_ports:
            return 'Windows'
        elif 22 in open_ports and 80 in open_ports:
            return 'Linux/Unix'
        elif 548 in open_ports:
            return 'macOS'
        return 'Unknown'


# ═══════════════════════════════════════════════════════════════════════════════
# THREAT INTELLIGENCE - Malware & IOC Detection
# ═══════════════════════════════════════════════════════════════════════════════

class ThreatIntel:
    """Threat intelligence and IOC detection"""
    
    def __init__(self, http_client: HTTPClient):
        self.http = http_client
    
    def analyze_hash(self, file_hash: str) -> Dict:
        """Analyze file hash for malware"""
        result = {
            'hash': file_hash,
            'hash_type': self._detect_hash_type(file_hash),
            'is_malicious': False,
            'threat_name': None,
            'threat_type': None,
            'severity': 'unknown',
            'first_seen': None,
            'last_seen': None,
            'detection_ratio': None,
            'vendors_detected': [],
            'tags': [],
            'ioc_type': 'file_hash',
            'analysis_timestamp': time.time()
        }
        
        # Check VirusTotal (would need API key)
        # Check MalwareBazaar
        self._check_malwarebazaar(file_hash, result)
        
        return result
    
    def analyze_ioc(self, ioc: str, ioc_type: str = 'auto') -> Dict:
        """Analyze Indicator of Compromise"""
        result = {
            'ioc': ioc,
            'ioc_type': ioc_type,
            'is_malicious': False,
            'threat_score': 0,
            'categories': [],
            'related_iocs': [],
            'first_seen': None,
            'last_seen': None,
            'reports': [],
            'analysis_timestamp': time.time()
        }
        
        # Auto-detect IOC type
        if ioc_type == 'auto':
            if Validators.is_valid_ip(ioc):
                result['ioc_type'] = 'ip'
            elif Validators.is_valid_domain(ioc):
                result['ioc_type'] = 'domain'
            elif Validators.is_valid_url(ioc):
                result['ioc_type'] = 'url'
            elif Validators.is_valid_hash(ioc)[0]:
                result['ioc_type'] = 'hash'
        
        return result
    
    def _detect_hash_type(self, hash_str: str) -> str:
        """Detect hash type"""
        length = len(hash_str)
        types = {32: 'MD5', 40: 'SHA1', 64: 'SHA256', 128: 'SHA512'}
        return types.get(length, 'Unknown')
    
    def _check_malwarebazaar(self, file_hash: str, result: Dict):
        """Check MalwareBazaar for hash"""
        try:
            resp = self.http.post(
                'https://mb-api.abuse.ch/api/v1/',
                data={'query': 'get_info', 'hash': file_hash}
            )
            if resp and resp.status_code == 200:
                data = resp.json()
                if data.get('query_status') == 'ok':
                    result['is_malicious'] = True
                    result['threat_name'] = data.get('data', [{}])[0].get('signature')
                    result['severity'] = 'high'
        except:
            pass


# ═══════════════════════════════════════════════════════════════════════════════
# GEOLOCATION INTELLIGENCE - Advanced Location Tracking
# ═══════════════════════════════════════════════════════════════════════════════

class GeolocationIntel:
    """Advanced geolocation intelligence"""
    
    def __init__(self, http_client: HTTPClient):
        self.http = http_client
    
    def locate_ip(self, ip: str) -> Dict:
        """Get detailed geolocation for IP"""
        result = {
            'ip': ip,
            'is_valid': Validators.is_valid_ip(ip),
            'country': None,
            'country_code': None,
            'region': None,
            'city': None,
            'postal_code': None,
            'latitude': None,
            'longitude': None,
            'timezone': None,
            'isp': None,
            'org': None,
            'asn': None,
            'is_proxy': False,
            'is_vpn': False,
            'is_tor': False,
            'is_datacenter': False,
            'threat_level': 'low',
            'map_url': None,
            'analysis_timestamp': time.time()
        }
        
        if not result['is_valid']:
            return result
        
        # Try multiple geolocation APIs
        self._geolocate_ipapi(ip, result)
        
        # Generate map URL
        if result['latitude'] and result['longitude']:
            result['map_url'] = f"https://www.google.com/maps?q={result['latitude']},{result['longitude']}"
        
        return result
    
    def _geolocate_ipapi(self, ip: str, result: Dict):
        """Use ip-api.com for geolocation"""
        try:
            data = self.http.get_json(f"http://ip-api.com/json/{ip}?fields=66846719")
            if data and data.get('status') == 'success':
                result['country'] = data.get('country')
                result['country_code'] = data.get('countryCode')
                result['region'] = data.get('regionName')
                result['city'] = data.get('city')
                result['postal_code'] = data.get('zip')
                result['latitude'] = data.get('lat')
                result['longitude'] = data.get('lon')
                result['timezone'] = data.get('timezone')
                result['isp'] = data.get('isp')
                result['org'] = data.get('org')
                result['asn'] = data.get('as')
                result['is_proxy'] = data.get('proxy', False)
                result['is_datacenter'] = data.get('hosting', False)
        except:
            pass
    
    def locate_phone(self, phone: str) -> Dict:
        """Get location from phone number"""
        result = {
            'phone': phone,
            'country': None,
            'region': None,
            'city': None,
            'carrier': None,
            'timezone': None,
            'analysis_timestamp': time.time()
        }
        
        # Clean number
        cleaned = re.sub(r'[\s\-\(\)\.\+]', '', phone)
        
        # Detect country from prefix
        country_prefixes = {
            '1': 'United States/Canada',
            '44': 'United Kingdom',
            '91': 'India',
            '86': 'China',
            '81': 'Japan',
            '49': 'Germany',
            '33': 'France',
        }
        
        for prefix, country in sorted(country_prefixes.items(), key=lambda x: -len(x[0])):
            if cleaned.startswith(prefix):
                result['country'] = country
                break
        
        return result


# ═══════════════════════════════════════════════════════════════════════════════
# DATABASE - Advanced Persistent Storage
# ═══════════════════════════════════════════════════════════════════════════════

class IntelDatabase:
    """SQLite database for intelligence storage with advanced features"""
    
    def __init__(self, db_path: str = "mdintel.db"):
        self.db_path = db_path
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self.lock = threading.Lock()
        self._init_db()
    
    def _init_db(self):
        """Initialize database tables"""
        with self.lock:
            cursor = self.conn.cursor()
            
            # Main results table
            cursor.execute('''CREATE TABLE IF NOT EXISTS intel_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                query TEXT NOT NULL,
                intel_type TEXT NOT NULL,
                timestamp REAL NOT NULL,
                data TEXT NOT NULL,
                sources TEXT,
                threat_level TEXT,
                confidence REAL,
                risk_score INTEGER DEFAULT 0,
                tags TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )''')
            
            # Search history
            cursor.execute('''CREATE TABLE IF NOT EXISTS search_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                query TEXT NOT NULL,
                intel_type TEXT NOT NULL,
                timestamp REAL NOT NULL,
                results_count INTEGER DEFAULT 0,
                execution_time REAL,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )''')
            
            # Watchlist for monitoring
            cursor.execute('''CREATE TABLE IF NOT EXISTS watchlist (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                query TEXT NOT NULL UNIQUE,
                intel_type TEXT NOT NULL,
                description TEXT,
                alert_on_change BOOLEAN DEFAULT 1,
                last_checked REAL,
                last_result TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )''')
            
            # Alerts
            cursor.execute('''CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                watchlist_id INTEGER,
                alert_type TEXT,
                message TEXT,
                data TEXT,
                acknowledged BOOLEAN DEFAULT 0,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (watchlist_id) REFERENCES watchlist(id)
            )''')
            
            # Tags
            cursor.execute('''CREATE TABLE IF NOT EXISTS tags (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                color TEXT DEFAULT '#00f0ff',
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )''')
            
            # Create indexes
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_query ON intel_results(query)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_type ON intel_results(intel_type)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_timestamp ON intel_results(timestamp)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_threat ON intel_results(threat_level)')
            
            self.conn.commit()
    
    def store_result(self, result: IntelResult) -> int:
        """Store intelligence result"""
        with self.lock:
            cursor = self.conn.cursor()
            cursor.execute('''INSERT INTO intel_results 
                (query, intel_type, timestamp, data, sources, threat_level, confidence, risk_score, tags)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                (result.query, result.intel_type.value, result.timestamp,
                 json.dumps(result.data, default=str), json.dumps(result.sources),
                 result.threat_level.value, result.confidence, result.risk_score,
                 json.dumps(result.tags)))
            self.conn.commit()
            return cursor.lastrowid
    
    def get_results(self, query: str = None, intel_type: str = None, 
                   threat_level: str = None, limit: int = 100,
                   start_date: float = None, end_date: float = None) -> List[Dict]:
        """Get stored results with filters"""
        with self.lock:
            cursor = self.conn.cursor()
            
            sql = 'SELECT * FROM intel_results WHERE 1=1'
            params = []
            
            if query:
                sql += ' AND query LIKE ?'
                params.append(f'%{query}%')
            
            if intel_type:
                sql += ' AND intel_type = ?'
                params.append(intel_type)
            
            if threat_level:
                sql += ' AND threat_level = ?'
                params.append(threat_level)
            
            if start_date:
                sql += ' AND timestamp >= ?'
                params.append(start_date)
            
            if end_date:
                sql += ' AND timestamp <= ?'
                params.append(end_date)
            
            sql += ' ORDER BY timestamp DESC LIMIT ?'
            params.append(limit)
            
            cursor.execute(sql, params)
            columns = [d[0] for d in cursor.description]
            
            results = []
            for row in cursor.fetchall():
                result = dict(zip(columns, row))
                result['data'] = json.loads(result['data'])
                result['sources'] = json.loads(result['sources']) if result['sources'] else []
                result['tags'] = json.loads(result['tags']) if result['tags'] else []
                results.append(result)
            
            return results
    
    def log_search(self, query: str, intel_type: str, results_count: int, execution_time: float = None):
        """Log search to history"""
        with self.lock:
            cursor = self.conn.cursor()
            cursor.execute('''INSERT INTO search_history 
                (query, intel_type, timestamp, results_count, execution_time)
                VALUES (?, ?, ?, ?, ?)''',
                (query, intel_type, time.time(), results_count, execution_time))
            self.conn.commit()
    
    def get_search_history(self, limit: int = 50) -> List[Dict]:
        """Get search history"""
        with self.lock:
            cursor = self.conn.cursor()
            cursor.execute('SELECT * FROM search_history ORDER BY timestamp DESC LIMIT ?', (limit,))
            columns = [d[0] for d in cursor.description]
            return [dict(zip(columns, row)) for row in cursor.fetchall()]
    
    def add_to_watchlist(self, query: str, intel_type: str, description: str = None) -> int:
        """Add item to watchlist"""
        with self.lock:
            cursor = self.conn.cursor()
            cursor.execute('''INSERT OR REPLACE INTO watchlist 
                (query, intel_type, description) VALUES (?, ?, ?)''',
                (query, intel_type, description))
            self.conn.commit()
            return cursor.lastrowid
    
    def get_watchlist(self) -> List[Dict]:
        """Get all watchlist items"""
        with self.lock:
            cursor = self.conn.cursor()
            cursor.execute('SELECT * FROM watchlist ORDER BY created_at DESC')
            columns = [d[0] for d in cursor.description]
            return [dict(zip(columns, row)) for row in cursor.fetchall()]
    
    def create_alert(self, watchlist_id: int, alert_type: str, message: str, data: Dict = None):
        """Create an alert"""
        with self.lock:
            cursor = self.conn.cursor()
            cursor.execute('''INSERT INTO alerts 
                (watchlist_id, alert_type, message, data) VALUES (?, ?, ?, ?)''',
                (watchlist_id, alert_type, message, json.dumps(data) if data else None))
            self.conn.commit()
    
    def get_alerts(self, unacknowledged_only: bool = False) -> List[Dict]:
        """Get alerts"""
        with self.lock:
            cursor = self.conn.cursor()
            sql = 'SELECT * FROM alerts'
            if unacknowledged_only:
                sql += ' WHERE acknowledged = 0'
            sql += ' ORDER BY created_at DESC'
            cursor.execute(sql)
            columns = [d[0] for d in cursor.description]
            return [dict(zip(columns, row)) for row in cursor.fetchall()]
    
    def get_stats(self) -> Dict:
        """Get comprehensive database statistics"""
        with self.lock:
            cursor = self.conn.cursor()
            
            stats = {}
            
            # Total results
            cursor.execute('SELECT COUNT(*) FROM intel_results')
            stats['total_results'] = cursor.fetchone()[0]
            
            # Results by type
            cursor.execute('SELECT intel_type, COUNT(*) FROM intel_results GROUP BY intel_type')
            stats['by_type'] = dict(cursor.fetchall())
            
            # Results by threat level
            cursor.execute('SELECT threat_level, COUNT(*) FROM intel_results GROUP BY threat_level')
            stats['by_threat_level'] = dict(cursor.fetchall())
            
            # Total searches
            cursor.execute('SELECT COUNT(*) FROM search_history')
            stats['total_searches'] = cursor.fetchone()[0]
            
            # Searches today
            today_start = datetime.now().replace(hour=0, minute=0, second=0).timestamp()
            cursor.execute('SELECT COUNT(*) FROM search_history WHERE timestamp >= ?', (today_start,))
            stats['searches_today'] = cursor.fetchone()[0]
            
            # Watchlist count
            cursor.execute('SELECT COUNT(*) FROM watchlist')
            stats['watchlist_count'] = cursor.fetchone()[0]
            
            # Unacknowledged alerts
            cursor.execute('SELECT COUNT(*) FROM alerts WHERE acknowledged = 0')
            stats['unread_alerts'] = cursor.fetchone()[0]
            
            # Most searched queries
            cursor.execute('''SELECT query, COUNT(*) as count FROM search_history 
                            GROUP BY query ORDER BY count DESC LIMIT 10''')
            stats['top_queries'] = [{'query': r[0], 'count': r[1]} for r in cursor.fetchall()]
            
            # Database size
            stats['db_size_bytes'] = os.path.getsize(self.db_path) if os.path.exists(self.db_path) else 0
            stats['db_size_mb'] = round(stats['db_size_bytes'] / (1024 * 1024), 2)
            
            return stats
    
    def export_to_json(self, filepath: str):
        """Export all data to JSON"""
        data = {
            'results': self.get_results(limit=100000),
            'history': self.get_search_history(limit=10000),
            'watchlist': self.get_watchlist(),
            'alerts': self.get_alerts(),
            'stats': self.get_stats(),
            'exported_at': datetime.now().isoformat()
        }
        
        with open(filepath, 'w') as f:
            json.dump(data, f, indent=2, default=str)
    
    def close(self):
        """Close database connection"""
        self.conn.close()


# ═══════════════════════════════════════════════════════════════════════════════
# REPORT GENERATOR - Professional Reports
# ═══════════════════════════════════════════════════════════════════════════════

class ReportGenerator:
    """Generate professional intelligence reports"""
    
    def __init__(self):
        self.template_dir = Path(__file__).parent / 'templates'
    
    def generate_text_report(self, result: IntelResult) -> str:
        """Generate text report"""
        report = f"""
╔══════════════════════════════════════════════════════════════════════════════════════════════╗
║                           MDIntel PRO - Intelligence Report                                  ║
║                           © 2026 MD ABU SHALEM ALAM | abushalem.site                         ║
╚══════════════════════════════════════════════════════════════════════════════════════════════╝

═══════════════════════════════════════════════════════════════════════════════════════════════
                                    INVESTIGATION SUMMARY
═══════════════════════════════════════════════════════════════════════════════════════════════

Query:          {result.query}
Type:           {result.intel_type.value}
Timestamp:      {datetime.fromtimestamp(result.timestamp).strftime('%Y-%m-%d %H:%M:%S UTC')}
Threat Level:   {result.threat_level.value}
Risk Score:     {result.risk_score}/100
Confidence:     {result.confidence * 100:.1f}%
Sources:        {', '.join(result.sources)}

═══════════════════════════════════════════════════════════════════════════════════════════════
                                    INTELLIGENCE DATA
═══════════════════════════════════════════════════════════════════════════════════════════════

{json.dumps(result.data, indent=2, default=str)}

═══════════════════════════════════════════════════════════════════════════════════════════════
                                    RELATED ENTITIES
═══════════════════════════════════════════════════════════════════════════════════════════════

{chr(10).join(['• ' + e for e in result.related_entities]) if result.related_entities else 'None identified'}

═══════════════════════════════════════════════════════════════════════════════════════════════
                                    RECOMMENDATIONS
═══════════════════════════════════════════════════════════════════════════════════════════════

{chr(10).join(['• ' + r for r in result.recommendations]) if result.recommendations else 'No specific recommendations'}

═══════════════════════════════════════════════════════════════════════════════════════════════
                                    TAGS
═══════════════════════════════════════════════════════════════════════════════════════════════

{', '.join(result.tags) if result.tags else 'None'}

═══════════════════════════════════════════════════════════════════════════════════════════════

Report generated by MDIntel PRO v{__version__}
© 2026 MD ABU SHALEM ALAM | https://abushalem.site | @MD-HACKER07

═══════════════════════════════════════════════════════════════════════════════════════════════
"""
        return report
    
    def generate_json_report(self, result: IntelResult) -> str:
        """Generate JSON report"""
        report_data = {
            'report_info': {
                'generator': 'MDIntel PRO',
                'version': __version__,
                'author': __author__,
                'website': __website__,
                'generated_at': datetime.now().isoformat()
            },
            'investigation': {
                'query': result.query,
                'type': result.intel_type.value,
                'timestamp': result.timestamp,
                'datetime': datetime.fromtimestamp(result.timestamp).isoformat()
            },
            'assessment': {
                'threat_level': result.threat_level.value,
                'risk_score': result.risk_score,
                'confidence': result.confidence
            },
            'data': result.data,
            'sources': result.sources,
            'related_entities': result.related_entities,
            'recommendations': result.recommendations,
            'tags': result.tags
        }
        
        return json.dumps(report_data, indent=2, default=str)
    
    def generate_html_report(self, result: IntelResult) -> str:
        """Generate HTML report"""
        threat_colors = {
            'UNKNOWN': '#888',
            'SAFE': '#00ff88',
            'LOW': '#00f0ff',
            'MEDIUM': '#ffaa00',
            'HIGH': '#ff6600',
            'CRITICAL': '#ff0055',
            'MALICIOUS': '#ff0000'
        }
        
        threat_color = threat_colors.get(result.threat_level.value, '#888')
        
        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="author" content="MD ABU SHALEM ALAM">
    <meta name="copyright" content="© 2026 MD ABU SHALEM ALAM - abushalem.site">
    <title>MDIntel Report - {result.query}</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{ font-family: 'Segoe UI', sans-serif; background: #0a0a1a; color: #e0e0ff; padding: 2rem; }}
        .container {{ max-width: 1000px; margin: 0 auto; }}
        .header {{ text-align: center; padding: 2rem; border-bottom: 2px solid #00f0ff; margin-bottom: 2rem; }}
        .header h1 {{ color: #00f0ff; font-size: 2rem; margin-bottom: 0.5rem; }}
        .header p {{ opacity: 0.7; }}
        .section {{ background: rgba(20,30,50,0.9); padding: 1.5rem; border-radius: 10px; margin-bottom: 1.5rem; border: 1px solid rgba(0,240,255,0.2); }}
        .section h2 {{ color: #00f0ff; margin-bottom: 1rem; font-size: 1.2rem; }}
        .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 1rem; }}
        .stat {{ text-align: center; padding: 1rem; background: rgba(0,0,0,0.3); border-radius: 8px; }}
        .stat-value {{ font-size: 1.5rem; font-weight: bold; color: #00f0ff; }}
        .stat-label {{ font-size: 0.85rem; opacity: 0.7; }}
        .threat-badge {{ display: inline-block; padding: 0.5rem 1rem; border-radius: 20px; font-weight: bold; background: {threat_color}22; color: {threat_color}; border: 1px solid {threat_color}; }}
        .data-block {{ background: rgba(0,0,0,0.3); padding: 1rem; border-radius: 8px; font-family: monospace; font-size: 0.85rem; overflow-x: auto; white-space: pre-wrap; max-height: 400px; overflow-y: auto; }}
        .footer {{ text-align: center; padding: 2rem; margin-top: 2rem; border-top: 1px solid rgba(0,240,255,0.2); opacity: 0.7; }}
        .footer a {{ color: #00f0ff; text-decoration: none; }}
        ul {{ list-style: none; }}
        ul li {{ padding: 0.3rem 0; }}
        ul li:before {{ content: "• "; color: #00f0ff; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🔍 MDIntel PRO - Intelligence Report</h1>
            <p>Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S UTC')}</p>
        </div>
        
        <div class="section">
            <h2>Investigation Summary</h2>
            <div class="grid">
                <div class="stat">
                    <div class="stat-value">{result.intel_type.value}</div>
                    <div class="stat-label">Type</div>
                </div>
                <div class="stat">
                    <div class="stat-value"><span class="threat-badge">{result.threat_level.value}</span></div>
                    <div class="stat-label">Threat Level</div>
                </div>
                <div class="stat">
                    <div class="stat-value">{result.risk_score}/100</div>
                    <div class="stat-label">Risk Score</div>
                </div>
                <div class="stat">
                    <div class="stat-value">{result.confidence * 100:.0f}%</div>
                    <div class="stat-label">Confidence</div>
                </div>
            </div>
            <p style="margin-top: 1rem;"><strong>Query:</strong> {result.query}</p>
            <p><strong>Sources:</strong> {', '.join(result.sources)}</p>
        </div>
        
        <div class="section">
            <h2>Intelligence Data</h2>
            <div class="data-block">{json.dumps(result.data, indent=2, default=str)}</div>
        </div>
        
        <div class="section">
            <h2>Related Entities</h2>
            <ul>
                {''.join([f'<li>{e}</li>' for e in result.related_entities]) if result.related_entities else '<li>None identified</li>'}
            </ul>
        </div>
        
        <div class="section">
            <h2>Recommendations</h2>
            <ul>
                {''.join([f'<li>{r}</li>' for r in result.recommendations]) if result.recommendations else '<li>No specific recommendations</li>'}
            </ul>
        </div>
        
        <div class="footer">
            <p>© 2026 <a href="https://abushalem.site" target="_blank">MD ABU SHALEM ALAM</a> | 
            <a href="https://github.com/MD-HACKER07" target="_blank">GitHub</a> | 
            MDIntel PRO v{__version__}</p>
        </div>
    </div>
    <script>document.addEventListener('contextmenu', e => e.preventDefault());</script>
</body>
</html>"""
        
        return html
    
    def save_report(self, result: IntelResult, filepath: str, format: str = 'html'):
        """Save report to file"""
        if format == 'html':
            content = self.generate_html_report(result)
        elif format == 'json':
            content = self.generate_json_report(result)
        else:
            content = self.generate_text_report(result)
        
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(content)
        
        logger.info(f"Report saved to {filepath}")


# ═══════════════════════════════════════════════════════════════════════════════
# MAIN ORCHESTRATOR - MDIntel PRO
# ═══════════════════════════════════════════════════════════════════════════════

class MDIntel:
    """
    MDIntel PRO - The Most Powerful OSINT Framework
    
    © 2026 MD ABU SHALEM ALAM | https://abushalem.site
    
    Features:
    - Domain Intelligence (DNS, WHOIS, SSL, Subdomains, WAF, CDN, Technologies)
    - IP Intelligence (Geolocation, ASN, Ports, Tor/VPN/Proxy Detection, Blacklists)
    - Email Intelligence (Validation, MX, Breaches, Social Profiles, Deliverability)
    - Username Search (50+ Platforms)
    - Phone Intelligence (Country Detection, Carrier, Line Type)
    - URL Analysis (Redirects, Phishing Detection, Threat Scoring)
    - Hash Intelligence (MD5/SHA/BLAKE2, Malware Lookup)
    - Image OSINT (EXIF, GPS, Hidden Data)
    - Cryptocurrency Tracing (Bitcoin, Ethereum)
    - Report Generation (HTML, JSON, Text)
    """
    
    def __init__(self, config: Dict = None):
        self.config = config or {}
        self.start_time = time.time()
        
        # Initialize HTTP client
        self.http = HTTPClient(
            timeout=self.config.get('timeout', 15),
            retries=self.config.get('retries', 3),
            proxy=self.config.get('proxy'),
            rate_limit=self.config.get('rate_limit', 0.3),
            rotate_ua=self.config.get('rotate_ua', True)
        )
        
        # Initialize intelligence modules
        self.domain_intel = DomainIntel(self.http)
        self.ip_intel = IPIntel(self.http)
        self.email_intel = EmailIntel(self.http, self.domain_intel)
        self.username_intel = UsernameIntel(self.http)
        self.phone_intel = PhoneIntel(self.http)
        self.hash_intel = HashIntel(self.http)
        self.url_intel = URLIntel(self.http, self.domain_intel)
        self.image_intel = ImageIntel(self.http)
        self.crypto_intel = CryptoIntel(self.http)
        
        # Advanced modules
        self.social_deep = SocialDeepScan(self.http)
        self.document_intel = DocumentIntel(self.http)
        self.network_recon = NetworkRecon(self.http)
        self.threat_intel = ThreatIntel(self.http)
        self.geolocation = GeolocationIntel(self.http)
        
        # Initialize database
        db_path = self.config.get('db_path', 'mdintel.db')
        self.database = IntelDatabase(db_path)
        
        # Initialize report generator
        self.report_generator = ReportGenerator()
        
        # Scan intensity
        self.intensity = ScanIntensity[self.config.get('intensity', 'NORMAL').upper()]
        
        logger.info(f"🔍 MDIntel PRO v{__version__} initialized - Codename: {__codename__}")
    
    def investigate(self, query: str, intel_type: IntelType = None, 
                   intensity: ScanIntensity = None) -> IntelResult:
        """
        Main investigation method - auto-detects type if not specified
        
        Args:
            query: The target to investigate
            intel_type: Type of intelligence (auto-detected if None)
            intensity: Scan intensity level
        
        Returns:
            IntelResult with gathered intelligence
        """
        start_time = time.time()
        query = query.strip()
        intensity = intensity or self.intensity
        
        # Auto-detect type
        if intel_type is None:
            intel_type = Validators.detect_intel_type(query)
        
        logger.info(f"🔍 Investigating: {query} (Type: {intel_type.value}, Intensity: {intensity.value})")
        
        # Gather intelligence based on type
        data = {}
        sources = []
        related_entities = []
        tags = []
        recommendations = []
        
        try:
            if intel_type == IntelType.DOMAIN:
                domain_info = self.domain_intel.gather(query, intensity)
                data = asdict(domain_info)
                sources = ['DNS', 'WHOIS', 'SSL', 'HTTP', 'CT_Logs']
                related_entities = domain_info.ip_addresses + domain_info.subdomains[:10]
                tags = self._generate_domain_tags(domain_info)
                recommendations = self._generate_domain_recommendations(domain_info)
                
            elif intel_type == IntelType.IP_ADDRESS:
                ip_info = self.ip_intel.gather(query, intensity)
                data = asdict(ip_info)
                sources = ['GeoIP', 'DNS', 'PortScan', 'DNSBL', 'TorCheck']
                if ip_info.hostname:
                    related_entities.append(ip_info.hostname)
                tags = self._generate_ip_tags(ip_info)
                recommendations = self._generate_ip_recommendations(ip_info)
                
            elif intel_type == IntelType.EMAIL:
                email_info = self.email_intel.gather(query)
                data = asdict(email_info)
                sources = ['DNS', 'MX', 'SMTP', 'SocialMedia', 'Gravatar']
                related_entities = email_info.related_emails + email_info.related_domains
                tags = self._generate_email_tags(email_info)
                recommendations = self._generate_email_recommendations(email_info)
                
            elif intel_type == IntelType.USERNAME:
                report = self.username_intel.generate_report(query)
                data = report
                sources = ['SocialMedia']
                related_entities = report.get('found_platforms', [])
                tags = ['username', f"presence_{report.get('found_count', 0)}"]
                
            elif intel_type == IntelType.PHONE:
                phone_info = self.phone_intel.analyze(query)
                data = phone_info
                sources = ['PhoneDB', 'CarrierLookup', 'GeoIP', 'SocialSearch']
                
                # Extract tags from phone info
                if phone_info.get('location', {}).get('country'):
                    tags.append(phone_info['location']['country'].lower().replace(' ', '_').replace('/', '_'))
                if phone_info.get('carrier_info', {}).get('line_type'):
                    tags.append(phone_info['carrier_info']['line_type'])
                if phone_info.get('carrier_info', {}).get('carrier'):
                    tags.append('carrier_identified')
                if phone_info.get('risk_assessment', {}).get('spam_score', 0) > 50:
                    tags.append('high_spam_risk')
                
                # Generate recommendations
                risk = phone_info.get('risk_assessment', {})
                if risk.get('spam_score', 0) > 70:
                    recommendations.append("⚠️ High spam risk - exercise caution")
                if risk.get('fraud_risk') == 'high':
                    recommendations.append("🚨 Potential fraud number - do not share personal info")
                if phone_info.get('carrier_info', {}).get('is_voip'):
                    recommendations.append("📞 VoIP number detected - may be used for anonymity")
                if phone_info.get('owner_info', {}).get('social_profiles'):
                    recommendations.append("🔍 Check social profiles for more information")
                
            elif intel_type == IntelType.HASH:
                hash_info = self.hash_intel.analyze(query)
                data = hash_info
                sources = ['HashDB', 'VirusTotal', 'MalwareBazaar']
                tags = [hash_info.get('type', 'unknown').lower()]
                if hash_info.get('malware_match'):
                    tags.append('malware')
                
            elif intel_type == IntelType.URL:
                url_info = self.url_intel.analyze(query)
                data = url_info
                sources = ['HTTP', 'SSL', 'DNS', 'SafeBrowsing']
                if url_info.get('final_url') and url_info['final_url'] != query:
                    related_entities.append(url_info['final_url'])
                tags = self._generate_url_tags(url_info)
                recommendations = self._generate_url_recommendations(url_info)
                
            elif intel_type == IntelType.IMAGE:
                image_info = self.image_intel.analyze(query)
                data = asdict(image_info)
                sources = ['EXIF', 'FileAnalysis']
                if image_info.gps_coordinates:
                    tags.append('has_gps')
                    related_entities.append(image_info.gps_coordinates.get('google_maps_url', ''))
                
            elif intel_type == IntelType.CRYPTO_ADDRESS:
                crypto_info = self.crypto_intel.analyze(query)
                data = asdict(crypto_info)
                sources = ['Blockchain', 'ExchangeDB']
                tags = [crypto_info.currency.lower()]
                related_entities = crypto_info.related_addresses
                
            else:
                # Generic investigation
                data = {'query': query, 'type': intel_type.value}
                sources = ['Generic']
        
        except Exception as e:
            logger.error(f"Investigation failed for {query}: {e}")
            data = {'error': str(e), 'query': query}
            sources = ['Error']
        
        # Calculate execution time
        execution_time = time.time() - start_time
        
        # Assess threat level
        threat_level = self._assess_threat(data, intel_type)
        
        # Calculate risk score
        risk_score = self._calculate_risk_score(data, intel_type, threat_level)
        
        # Create result
        result = IntelResult(
            query=query,
            intel_type=intel_type,
            timestamp=time.time(),
            data=data,
            sources=sources,
            threat_level=threat_level,
            confidence=0.85,
            related_entities=related_entities[:20],
            tags=tags,
            risk_score=risk_score,
            recommendations=recommendations
        )
        
        # Store result
        self.database.store_result(result)
        self.database.log_search(query, intel_type.value, 1, execution_time)
        
        logger.info(f"✅ Investigation complete: {query} ({execution_time:.2f}s)")
        
        return result
    
    def _assess_threat(self, data: Dict, intel_type: IntelType) -> ThreatLevel:
        """Assess threat level from gathered data"""
        if intel_type == IntelType.IP_ADDRESS:
            if data.get('is_tor'):
                return ThreatLevel.HIGH
            if data.get('blacklists'):
                return ThreatLevel.CRITICAL if len(data['blacklists']) > 3 else ThreatLevel.HIGH
            if data.get('is_vpn') or data.get('is_proxy'):
                return ThreatLevel.MEDIUM
            if data.get('is_private'):
                return ThreatLevel.SAFE
            if data.get('reputation_score', 50) < 30:
                return ThreatLevel.HIGH
            return ThreatLevel.LOW
            
        elif intel_type == IntelType.EMAIL:
            if data.get('is_disposable'):
                return ThreatLevel.MEDIUM
            if data.get('breach_count', 0) > 5:
                return ThreatLevel.HIGH
            if data.get('breach_count', 0) > 0:
                return ThreatLevel.MEDIUM
            if not data.get('mx_exists'):
                return ThreatLevel.MEDIUM
            return ThreatLevel.SAFE
            
        elif intel_type == IntelType.URL:
            threat_score = data.get('threat_score', 0)
            phishing_prob = data.get('phishing_probability', 0)
            
            if phishing_prob > 0.7 or threat_score > 70:
                return ThreatLevel.CRITICAL
            if phishing_prob > 0.4 or threat_score > 40:
                return ThreatLevel.HIGH
            if phishing_prob > 0.2 or threat_score > 20:
                return ThreatLevel.MEDIUM
            return ThreatLevel.SAFE
            
        elif intel_type == IntelType.HASH:
            if data.get('malware_match'):
                return ThreatLevel.MALICIOUS
            if data.get('threat_level') == 'high':
                return ThreatLevel.HIGH
            return ThreatLevel.UNKNOWN
            
        elif intel_type == IntelType.DOMAIN:
            if data.get('age_days', 365) < 30:
                return ThreatLevel.MEDIUM
            if not data.get('ssl_info', {}).get('valid'):
                return ThreatLevel.LOW
            if data.get('reputation_score', 50) < 30:
                return ThreatLevel.MEDIUM
            return ThreatLevel.SAFE
            
        elif intel_type == IntelType.CRYPTO_ADDRESS:
            if data.get('is_scam'):
                return ThreatLevel.CRITICAL
            if data.get('is_mixer'):
                return ThreatLevel.HIGH
            if data.get('risk_score', 0) > 50:
                return ThreatLevel.MEDIUM
            return ThreatLevel.UNKNOWN
        
        return ThreatLevel.UNKNOWN
    
    def _calculate_risk_score(self, data: Dict, intel_type: IntelType, threat_level: ThreatLevel) -> int:
        """Calculate overall risk score (0-100)"""
        base_scores = {
            ThreatLevel.SAFE: 10,
            ThreatLevel.LOW: 25,
            ThreatLevel.UNKNOWN: 40,
            ThreatLevel.MEDIUM: 55,
            ThreatLevel.HIGH: 75,
            ThreatLevel.CRITICAL: 90,
            ThreatLevel.MALICIOUS: 100
        }
        
        score = base_scores.get(threat_level, 40)
        
        # Adjust based on specific data
        if intel_type == IntelType.IP_ADDRESS:
            if data.get('blacklists'):
                score += len(data['blacklists']) * 5
            if data.get('is_tor'):
                score += 15
        elif intel_type == IntelType.EMAIL:
            score += data.get('breach_count', 0) * 3
        elif intel_type == IntelType.URL:
            score = max(score, data.get('threat_score', 0))
        
        return min(100, max(0, score))
    
    def _generate_domain_tags(self, info: DomainInfo) -> List[str]:
        """Generate tags for domain"""
        tags = ['domain']
        if info.waf_detected:
            tags.append(f'waf_{info.waf_detected.lower().replace(" ", "_")}')
        if info.cdn_detected:
            tags.append(f'cdn_{info.cdn_detected.lower().replace(" ", "_")}')
        if info.cms_detected:
            tags.append(f'cms_{info.cms_detected.lower()}')
        if info.ssl_info.get('valid'):
            tags.append('ssl_valid')
        if info.age_days < 30:
            tags.append('new_domain')
        elif info.age_days > 1825:
            tags.append('established')
        return tags
    
    def _generate_ip_tags(self, info: IPInfo) -> List[str]:
        """Generate tags for IP"""
        tags = [f'ipv{info.version}']
        if info.is_tor:
            tags.append('tor')
        if info.is_vpn:
            tags.append('vpn')
        if info.is_proxy:
            tags.append('proxy')
        if info.is_datacenter:
            tags.append('datacenter')
        if info.country_code:
            tags.append(f'country_{info.country_code.lower()}')
        if info.blacklists:
            tags.append('blacklisted')
        return tags
    
    def _generate_email_tags(self, info: EmailInfo) -> List[str]:
        """Generate tags for email"""
        tags = ['email']
        if info.is_disposable:
            tags.append('disposable')
        if info.is_free_provider:
            tags.append('free_provider')
        if info.is_role_account:
            tags.append('role_account')
        if info.breach_count > 0:
            tags.append('breached')
        if info.gravatar_url:
            tags.append('has_gravatar')
        return tags
    
    def _generate_url_tags(self, info: Dict) -> List[str]:
        """Generate tags for URL"""
        tags = ['url']
        if info.get('is_shortened'):
            tags.append('shortened')
        if info.get('redirect_count', 0) > 0:
            tags.append('redirects')
        if info.get('ssl_info', {}).get('valid'):
            tags.append('https')
        if info.get('phishing_probability', 0) > 0.3:
            tags.append('suspicious')
        return tags
    
    def _generate_domain_recommendations(self, info: DomainInfo) -> List[str]:
        """Generate recommendations for domain"""
        recs = []
        if not info.ssl_info.get('valid'):
            recs.append("⚠️ SSL certificate is invalid or missing - exercise caution")
        if info.age_days < 30:
            recs.append("⚠️ Domain is very new (< 30 days) - verify legitimacy")
        if not info.security_headers:
            recs.append("ℹ️ No security headers detected - may indicate poor security practices")
        if info.waf_detected:
            recs.append(f"ℹ️ WAF detected ({info.waf_detected}) - direct attacks may be blocked")
        return recs
    
    def _generate_ip_recommendations(self, info: IPInfo) -> List[str]:
        """Generate recommendations for IP"""
        recs = []
        if info.is_tor:
            recs.append("⚠️ This is a Tor exit node - traffic may be anonymized")
        if info.is_vpn:
            recs.append("⚠️ This appears to be a VPN/Proxy - true origin is hidden")
        if info.blacklists:
            recs.append(f"🚨 IP is blacklisted on {len(info.blacklists)} lists - likely malicious")
        if info.open_ports:
            exposed = [p for p in info.open_ports if p.get('port') in [23, 3389, 5900]]
            if exposed:
                recs.append("⚠️ Sensitive services exposed (Telnet/RDP/VNC)")
        return recs
    
    def _generate_email_recommendations(self, info: EmailInfo) -> List[str]:
        """Generate recommendations for email"""
        recs = []
        if info.is_disposable:
            recs.append("⚠️ Disposable email - likely temporary/anonymous")
        if info.breach_count > 0:
            recs.append(f"🚨 Email found in {info.breach_count} data breaches")
        if not info.mx_exists:
            recs.append("⚠️ No MX records - email may not be deliverable")
        if info.is_role_account:
            recs.append("ℹ️ This is a role-based email (not personal)")
        return recs
    
    def _generate_url_recommendations(self, info: Dict) -> List[str]:
        """Generate recommendations for URL"""
        recs = []
        if info.get('phishing_probability', 0) > 0.5:
            recs.append("🚨 HIGH PHISHING RISK - Do not enter credentials")
        if info.get('is_shortened'):
            recs.append("⚠️ URL shortener used - destination was hidden")
        if info.get('redirect_count', 0) > 3:
            recs.append("⚠️ Multiple redirects detected - may be evasion technique")
        for indicator in info.get('threat_indicators', []):
            if indicator.get('severity') == 'critical':
                recs.append(f"🚨 {indicator.get('description')}")
        return recs
    
    def bulk_investigate(self, queries: List[str], intel_type: IntelType = None) -> List[IntelResult]:
        """Investigate multiple queries"""
        results = []
        total = len(queries)
        
        for i, query in enumerate(queries, 1):
            logger.info(f"Processing {i}/{total}: {query}")
            try:
                result = self.investigate(query, intel_type)
                results.append(result)
            except Exception as e:
                logger.error(f"Failed to investigate {query}: {e}")
        
        return results
    
    def generate_report(self, result: IntelResult, format: str = 'text') -> str:
        """Generate report for result"""
        if format == 'html':
            return self.report_generator.generate_html_report(result)
        elif format == 'json':
            return self.report_generator.generate_json_report(result)
        else:
            return self.report_generator.generate_text_report(result)
    
    def save_report(self, result: IntelResult, filepath: str, format: str = 'html'):
        """Save report to file"""
        self.report_generator.save_report(result, filepath, format)
    
    def get_stats(self) -> Dict:
        """Get framework statistics"""
        uptime = time.time() - self.start_time
        
        return {
            'version': __version__,
            'codename': __codename__,
            'author': __author__,
            'website': __website__,
            'uptime_seconds': round(uptime, 2),
            'uptime_formatted': str(timedelta(seconds=int(uptime))),
            'http_requests': self.http.request_count,
            'database': self.database.get_stats(),
            'intensity': self.intensity.value
        }
    
    def export_data(self, filepath: str, format: str = 'json'):
        """Export all data"""
        if format == 'json':
            self.database.export_to_json(filepath)
        logger.info(f"Data exported to {filepath}")
    
    def add_to_watchlist(self, query: str, intel_type: IntelType = None, description: str = None):
        """Add query to watchlist for monitoring"""
        if intel_type is None:
            intel_type = Validators.detect_intel_type(query)
        self.database.add_to_watchlist(query, intel_type.value, description)
        logger.info(f"Added to watchlist: {query}")
    
    def cleanup(self):
        """Cleanup resources"""
        self.database.close()
        logger.info("MDIntel shutdown complete")


# ═══════════════════════════════════════════════════════════════════════════════
# CLI INTERFACE
# ═══════════════════════════════════════════════════════════════════════════════

def print_colored(text: str, color: str = 'cyan'):
    """Print colored text"""
    colors = {
        'red': '\033[91m',
        'green': '\033[92m',
        'yellow': '\033[93m',
        'blue': '\033[94m',
        'magenta': '\033[95m',
        'cyan': '\033[96m',
        'white': '\033[97m',
        'reset': '\033[0m'
    }
    print(f"{colors.get(color, '')}{text}{colors['reset']}")


def main():
    """Main CLI interface"""
    print(BANNER)
    
    intel = MDIntel()
    
    while True:
        print("\n" + "═" * 80)
        print_colored("                           MAIN MENU", 'cyan')
        print("═" * 80)
        print_colored(" 1.  🔍 Quick Investigate (Auto-detect)", 'white')
        print_colored(" 2.  🌐 Domain Intelligence", 'white')
        print_colored(" 3.  🖥️  IP Address Intelligence", 'white')
        print_colored(" 4.  📧 Email Intelligence", 'white')
        print_colored(" 5.  👤 Username Search (50+ Platforms)", 'white')
        print_colored(" 6.  📱 Phone Number Lookup", 'white')
        print_colored(" 7.  🔗 URL Analysis", 'white')
        print_colored(" 8.  🔐 Hash Lookup", 'white')
        print_colored(" 9.  🖼️  Image OSINT (EXIF/GPS)", 'white')
        print_colored("10.  💰 Cryptocurrency Address", 'white')
        print_colored("11.  📊 Calculate Hashes", 'white')
        print_colored("12.  📜 View Search History", 'white')
        print_colored("13.  📈 View Statistics", 'white')
        print_colored("14.  💾 Export Data", 'white')
        print_colored(" 0.  🚪 Exit", 'red')
        print("═" * 80)
        
        choice = input("\n Enter choice: ").strip()
        
        try:
            if choice == "0":
                print_colored("\n👋 Goodbye! Stay safe.", 'yellow')
                intel.cleanup()
                break
                
            elif choice == "1":
                query = input(" Enter query (domain/IP/email/username/URL/hash): ").strip()
                if query:
                    result = intel.investigate(query)
                    print(intel.generate_report(result, 'text'))
                    
            elif choice == "2":
                domain = input(" Enter domain: ").strip()
                if domain:
                    result = intel.investigate(domain, IntelType.DOMAIN)
                    print(intel.generate_report(result, 'text'))
                    
            elif choice == "3":
                ip = input(" Enter IP address: ").strip()
                if ip:
                    result = intel.investigate(ip, IntelType.IP_ADDRESS)
                    print(intel.generate_report(result, 'text'))
                    
            elif choice == "4":
                email = input(" Enter email address: ").strip()
                if email:
                    result = intel.investigate(email, IntelType.EMAIL)
                    print(intel.generate_report(result, 'text'))
                    
            elif choice == "5":
                username = input(" Enter username: ").strip()
                if username:
                    print_colored("\n🔍 Searching across 50+ platforms...", 'yellow')
                    result = intel.investigate(username, IntelType.USERNAME)
                    
                    profiles = result.data.get('profiles', {})
                    found = [(p, d) for p, d in profiles.items() if d.get('exists')]
                    
                    print_colored(f"\n✅ Found on {len(found)} platforms:", 'green')
                    for platform, data in sorted(found, key=lambda x: x[0]):
                        print_colored(f"   • {platform}: {data['url']}", 'cyan')
                    
                    print_colored(f"\n❌ Not found on {len(profiles) - len(found)} platforms", 'red')
                    print_colored(f"\n📊 Presence Score: {result.data.get('presence_score', 0):.1f}%", 'yellow')
                    
            elif choice == "6":
                phone = input(" Enter phone number: ").strip()
                if phone:
                    result = intel.investigate(phone, IntelType.PHONE)
                    print(intel.generate_report(result, 'text'))
                    
            elif choice == "7":
                url = input(" Enter URL: ").strip()
                if url:
                    result = intel.investigate(url, IntelType.URL)
                    print(intel.generate_report(result, 'text'))
                    
            elif choice == "8":
                hash_str = input(" Enter hash (MD5/SHA1/SHA256): ").strip()
                if hash_str:
                    result = intel.investigate(hash_str, IntelType.HASH)
                    print(intel.generate_report(result, 'text'))
                    
            elif choice == "9":
                filepath = input(" Enter image file path: ").strip()
                if filepath:
                    result = intel.investigate(filepath, IntelType.IMAGE)
                    print(intel.generate_report(result, 'text'))
                    
            elif choice == "10":
                address = input(" Enter crypto address (BTC/ETH): ").strip()
                if address:
                    result = intel.investigate(address, IntelType.CRYPTO_ADDRESS)
                    print(intel.generate_report(result, 'text'))
                    
            elif choice == "11":
                text = input(" Enter text to hash: ").strip()
                if text:
                    hashes = intel.hash_intel.calculate_hashes(text)
                    print_colored("\n📊 Calculated Hashes:", 'cyan')
                    for algo, hash_val in hashes.items():
                        print(f"   {algo}: {hash_val}")
                    
            elif choice == "12":
                history = intel.database.get_search_history(limit=20)
                print_colored("\n📜 Recent Searches:", 'cyan')
                for h in history:
                    dt = datetime.fromtimestamp(h['timestamp']).strftime('%Y-%m-%d %H:%M')
                    print(f"   [{dt}] {h['intel_type']}: {h['query']}")
                    
            elif choice == "13":
                stats = intel.get_stats()
                print_colored("\n📈 Statistics:", 'cyan')
                print(f"   Version: {stats['version']} ({stats['codename']})")
                print(f"   Uptime: {stats['uptime_formatted']}")
                print(f"   HTTP Requests: {stats['http_requests']}")
                print(f"   Total Searches: {stats['database']['total_searches']}")
                print(f"   Total Results: {stats['database']['total_results']}")
                print(f"   Database Size: {stats['database']['db_size_mb']} MB")
                
            elif choice == "14":
                filepath = input(" Enter export filepath (default: mdintel_export.json): ").strip()
                if not filepath:
                    filepath = "mdintel_export.json"
                intel.export_data(filepath)
                print_colored(f"\n✅ Data exported to {filepath}", 'green')
                
            else:
                print_colored("\n❌ Invalid choice", 'red')
                
        except KeyboardInterrupt:
            print_colored("\n\n⚠️ Operation cancelled", 'yellow')
        except Exception as e:
            print_colored(f"\n❌ Error: {e}", 'red')
            logger.error(f"CLI error: {e}")


if __name__ == "__main__":
    main()
