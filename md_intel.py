"""
╔══════════════════════════════════════════════════════════════════════════════╗
║  MDIntel - Advanced Open Source Intelligence (OSINT) Framework               ║
║                                                                              ║
║  Copyright © 2026 MD ABU SHALEM ALAM                                         ║
║  Website: https://abushalem.site                                             ║
║  GitHub: https://github.com/MD-HACKER07                                      ║
║                                                                              ║
║  ALL RIGHTS RESERVED - FOR EDUCATIONAL PURPOSES ONLY                         ║
╚══════════════════════════════════════════════════════════════════════════════╝
"""

__author__ = "MD ABU SHALEM ALAM"
__website__ = "https://abushalem.site"
__version__ = "1.0.0"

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
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Any, Set
from dataclasses import dataclass, asdict, field
from collections import defaultdict
from enum import Enum
import ipaddress
import ssl
import struct

# HTTP requests
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

# DNS
try:
    import dns.resolver
    import dns.reversename
    HAS_DNS = True
except ImportError:
    HAS_DNS = False

# Whois
try:
    import whois
    HAS_WHOIS = True
except ImportError:
    HAS_WHOIS = False

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - [%(levelname)s] - %(message)s',
    handlers=[logging.FileHandler('mdintel.log', encoding='utf-8'), logging.StreamHandler()]
)
logger = logging.getLogger('MDIntel')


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


class ThreatLevel(Enum):
    """Threat assessment levels"""
    UNKNOWN = "UNKNOWN"
    SAFE = "SAFE"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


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


@dataclass
class DomainInfo:
    """Domain intelligence data"""
    domain: str
    registrar: Optional[str] = None
    creation_date: Optional[str] = None
    expiration_date: Optional[str] = None
    name_servers: List[str] = field(default_factory=list)
    dns_records: Dict[str, List[str]] = field(default_factory=dict)
    ip_addresses: List[str] = field(default_factory=list)
    mx_records: List[str] = field(default_factory=list)
    txt_records: List[str] = field(default_factory=list)
    subdomains: List[str] = field(default_factory=list)
    technologies: List[str] = field(default_factory=list)
    ssl_info: Dict[str, Any] = field(default_factory=dict)


@dataclass
class IPInfo:
    """IP address intelligence data"""
    ip: str
    version: int = 4
    is_private: bool = False
    hostname: Optional[str] = None
    asn: Optional[str] = None
    org: Optional[str] = None
    isp: Optional[str] = None
    country: Optional[str] = None
    city: Optional[str] = None
    region: Optional[str] = None
    timezone: Optional[str] = None
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    open_ports: List[int] = field(default_factory=list)
    reverse_dns: Optional[str] = None
    is_proxy: bool = False
    is_vpn: bool = False
    is_tor: bool = False


@dataclass
class EmailInfo:
    """Email intelligence data"""
    email: str
    is_valid_format: bool = False
    domain: Optional[str] = None
    username: Optional[str] = None
    mx_exists: bool = False
    is_disposable: bool = False
    is_free_provider: bool = False
    breaches: List[str] = field(default_factory=list)
    social_profiles: List[str] = field(default_factory=list)
    related_domains: List[str] = field(default_factory=list)


@dataclass
class PersonInfo:
    """Person intelligence data"""
    name: str
    emails: List[str] = field(default_factory=list)
    phones: List[str] = field(default_factory=list)
    addresses: List[str] = field(default_factory=list)
    social_profiles: Dict[str, str] = field(default_factory=dict)
    usernames: List[str] = field(default_factory=list)
    related_people: List[str] = field(default_factory=list)
    companies: List[str] = field(default_factory=list)


# ═══════════════════════════════════════════════════════════════════════════════
# HTTP CLIENT - Robust Request Handler
# ═══════════════════════════════════════════════════════════════════════════════

class HTTPClient:
    """Robust HTTP client with retry logic"""
    
    DEFAULT_HEADERS = {
        'User-Agent': 'MDIntel/1.0 (OSINT Framework; +https://abushalem.site)',
        'Accept': 'application/json, text/html, */*',
        'Accept-Language': 'en-US,en;q=0.9',
        'Connection': 'keep-alive'
    }
    
    def __init__(self, timeout: int = 15, retries: int = 3):
        self.timeout = timeout
        self.session = requests.Session()
        
        # Configure retry strategy
        retry_strategy = Retry(
            total=retries,
            backoff_factor=1,
            status_forcelist=[429, 500, 502, 503, 504]
        )
        adapter = HTTPAdapter(max_retries=retry_strategy)
        self.session.mount("http://", adapter)
        self.session.mount("https://", adapter)
        self.session.headers.update(self.DEFAULT_HEADERS)
    
    def get(self, url: str, params: Dict = None, headers: Dict = None) -> Optional[requests.Response]:
        """Make GET request"""
        try:
            resp = self.session.get(url, params=params, headers=headers, timeout=self.timeout)
            return resp
        except Exception as e:
            logger.debug(f"GET request failed for {url}: {e}")
            return None
    
    def post(self, url: str, data: Dict = None, json_data: Dict = None, headers: Dict = None) -> Optional[requests.Response]:
        """Make POST request"""
        try:
            resp = self.session.post(url, data=data, json=json_data, headers=headers, timeout=self.timeout)
            return resp
        except Exception as e:
            logger.debug(f"POST request failed for {url}: {e}")
            return None
    
    def get_json(self, url: str, params: Dict = None) -> Optional[Dict]:
        """Get JSON response"""
        resp = self.get(url, params=params)
        if resp and resp.status_code == 200:
            try:
                return resp.json()
            except:
                pass
        return None


# ═══════════════════════════════════════════════════════════════════════════════
# VALIDATORS - Input Validation
# ═══════════════════════════════════════════════════════════════════════════════

class Validators:
    """Input validation utilities"""
    
    EMAIL_REGEX = re.compile(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$')
    DOMAIN_REGEX = re.compile(r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$')
    URL_REGEX = re.compile(r'^https?://(?:[-\w.]|(?:%[\da-fA-F]{2}))+')
    PHONE_REGEX = re.compile(r'^\+?[1-9]\d{1,14}$')
    MD5_REGEX = re.compile(r'^[a-fA-F0-9]{32}$')
    SHA1_REGEX = re.compile(r'^[a-fA-F0-9]{40}$')
    SHA256_REGEX = re.compile(r'^[a-fA-F0-9]{64}$')
    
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
    def is_valid_hash(hash_str: str) -> Tuple[bool, str]:
        """Check if string is a valid hash and return type"""
        if Validators.MD5_REGEX.match(hash_str):
            return True, "MD5"
        elif Validators.SHA1_REGEX.match(hash_str):
            return True, "SHA1"
        elif Validators.SHA256_REGEX.match(hash_str):
            return True, "SHA256"
        return False, "UNKNOWN"
    
    @staticmethod
    def detect_intel_type(query: str) -> IntelType:
        """Auto-detect intelligence type from query"""
        query = query.strip()
        
        if Validators.is_valid_email(query):
            return IntelType.EMAIL
        elif Validators.is_valid_ip(query):
            return IntelType.IP_ADDRESS
        elif Validators.is_valid_url(query):
            return IntelType.URL
        elif Validators.is_valid_domain(query):
            return IntelType.DOMAIN
        elif Validators.is_valid_phone(query):
            return IntelType.PHONE
        elif Validators.is_valid_hash(query)[0]:
            return IntelType.HASH
        elif '@' not in query and '.' not in query and len(query) < 50:
            return IntelType.USERNAME
        else:
            return IntelType.PERSON


# ═══════════════════════════════════════════════════════════════════════════════
# DOMAIN INTELLIGENCE - Domain/DNS Analysis
# ═══════════════════════════════════════════════════════════════════════════════

class DomainIntel:
    """Domain intelligence gathering"""
    
    COMMON_SUBDOMAINS = [
        'www', 'mail', 'ftp', 'smtp', 'pop', 'imap', 'webmail',
        'admin', 'portal', 'api', 'dev', 'staging', 'test', 'beta',
        'blog', 'shop', 'store', 'app', 'mobile', 'm', 'cdn',
        'static', 'assets', 'img', 'images', 'media', 'video',
        'vpn', 'remote', 'gateway', 'proxy', 'ns1', 'ns2', 'dns',
        'mx', 'mx1', 'mx2', 'email', 'secure', 'login', 'auth',
        'sso', 'id', 'account', 'accounts', 'dashboard', 'panel',
        'cpanel', 'whm', 'plesk', 'webmin', 'phpmyadmin', 'mysql',
        'db', 'database', 'sql', 'backup', 'bak', 'old', 'new',
        'support', 'help', 'docs', 'wiki', 'forum', 'community'
    ]
    
    def __init__(self, http_client: HTTPClient):
        self.http = http_client
    
    def gather(self, domain: str) -> DomainInfo:
        """Gather comprehensive domain intelligence"""
        info = DomainInfo(domain=domain)
        
        # DNS Records
        info.dns_records = self._get_dns_records(domain)
        info.ip_addresses = info.dns_records.get('A', [])
        info.mx_records = info.dns_records.get('MX', [])
        info.txt_records = info.dns_records.get('TXT', [])
        info.name_servers = info.dns_records.get('NS', [])
        
        # WHOIS
        whois_data = self._get_whois(domain)
        if whois_data:
            info.registrar = whois_data.get('registrar')
            info.creation_date = whois_data.get('creation_date')
            info.expiration_date = whois_data.get('expiration_date')
        
        # SSL Certificate
        info.ssl_info = self._get_ssl_info(domain)
        
        # Subdomain enumeration
        info.subdomains = self._enumerate_subdomains(domain)
        
        # Technology detection
        info.technologies = self._detect_technologies(domain)
        
        logger.info(f"Domain intel gathered for {domain}")
        return info
    
    def _get_dns_records(self, domain: str) -> Dict[str, List[str]]:
        """Get DNS records for domain"""
        records = {}
        record_types = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'SOA']
        
        if not HAS_DNS:
            # Fallback to socket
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
                'creation_date': str(w.creation_date) if w.creation_date else None,
                'expiration_date': str(w.expiration_date) if w.expiration_date else None,
                'name_servers': w.name_servers if w.name_servers else [],
                'status': w.status if w.status else [],
                'emails': w.emails if w.emails else [],
                'org': w.org,
                'country': w.country
            }
        except Exception as e:
            logger.debug(f"WHOIS lookup failed for {domain}: {e}")
            return None
    
    def _get_ssl_info(self, domain: str, port: int = 443) -> Dict:
        """Get SSL certificate information"""
        try:
            context = ssl.create_default_context()
            with socket.create_connection((domain, port), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=domain) as ssock:
                    cert = ssock.getpeercert()
                    
                    return {
                        'subject': dict(x[0] for x in cert.get('subject', [])),
                        'issuer': dict(x[0] for x in cert.get('issuer', [])),
                        'version': cert.get('version'),
                        'serial_number': cert.get('serialNumber'),
                        'not_before': cert.get('notBefore'),
                        'not_after': cert.get('notAfter'),
                        'san': [x[1] for x in cert.get('subjectAltName', [])],
                        'valid': True
                    }
        except Exception as e:
            logger.debug(f"SSL info failed for {domain}: {e}")
            return {'valid': False, 'error': str(e)}
    
    def _enumerate_subdomains(self, domain: str, threads: int = 10) -> List[str]:
        """Enumerate subdomains"""
        found = []
        
        def check_subdomain(subdomain: str):
            full_domain = f"{subdomain}.{domain}"
            try:
                socket.gethostbyname(full_domain)
                found.append(full_domain)
            except:
                pass
        
        # Use threading for faster enumeration
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=threads) as executor:
            executor.map(check_subdomain, self.COMMON_SUBDOMAINS)
        
        return sorted(found)
    
    def _detect_technologies(self, domain: str) -> List[str]:
        """Detect web technologies"""
        technologies = []
        
        try:
            resp = self.http.get(f"https://{domain}", headers={'User-Agent': 'Mozilla/5.0'})
            if not resp:
                resp = self.http.get(f"http://{domain}", headers={'User-Agent': 'Mozilla/5.0'})
            
            if resp:
                headers = resp.headers
                content = resp.text.lower()
                
                # Server detection
                server = headers.get('Server', '')
                if server:
                    technologies.append(f"Server: {server}")
                
                # Framework detection
                if 'x-powered-by' in headers:
                    technologies.append(f"Powered-By: {headers['x-powered-by']}")
                
                # CMS detection
                if 'wp-content' in content or 'wordpress' in content:
                    technologies.append("CMS: WordPress")
                elif 'drupal' in content:
                    technologies.append("CMS: Drupal")
                elif 'joomla' in content:
                    technologies.append("CMS: Joomla")
                
                # JavaScript frameworks
                if 'react' in content or 'reactdom' in content:
                    technologies.append("JS: React")
                if 'angular' in content:
                    technologies.append("JS: Angular")
                if 'vue' in content:
                    technologies.append("JS: Vue.js")
                if 'jquery' in content:
                    technologies.append("JS: jQuery")
                
                # Analytics
                if 'google-analytics' in content or 'gtag' in content:
                    technologies.append("Analytics: Google Analytics")
                
        except Exception as e:
            logger.debug(f"Technology detection failed for {domain}: {e}")
        
        return technologies


# ═══════════════════════════════════════════════════════════════════════════════
# IP INTELLIGENCE - IP Address Analysis
# ═══════════════════════════════════════════════════════════════════════════════

class IPIntel:
    """IP address intelligence gathering"""
    
    COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 993, 995, 
                   3306, 3389, 5432, 5900, 6379, 8080, 8443, 27017]
    
    # Free IP geolocation APIs
    GEOIP_APIS = [
        "http://ip-api.com/json/{ip}",
        "https://ipapi.co/{ip}/json/",
        "https://ipinfo.io/{ip}/json"
    ]
    
    def __init__(self, http_client: HTTPClient):
        self.http = http_client
    
    def gather(self, ip: str) -> IPInfo:
        """Gather comprehensive IP intelligence"""
        info = IPInfo(ip=ip)
        
        # Validate and get basic info
        try:
            addr = ipaddress.ip_address(ip)
            info.version = addr.version
            info.is_private = addr.is_private
        except ValueError:
            return info
        
        # Skip detailed lookup for private IPs
        if info.is_private:
            info.hostname = self._get_hostname(ip)
            return info
        
        # Geolocation
        geo_data = self._get_geolocation(ip)
        if geo_data:
            info.country = geo_data.get('country') or geo_data.get('country_name')
            info.city = geo_data.get('city')
            info.region = geo_data.get('region') or geo_data.get('regionName')
            info.timezone = geo_data.get('timezone')
            info.latitude = geo_data.get('lat') or geo_data.get('latitude')
            info.longitude = geo_data.get('lon') or geo_data.get('longitude')
            info.isp = geo_data.get('isp') or geo_data.get('org')
            info.org = geo_data.get('org') or geo_data.get('as')
            info.asn = geo_data.get('as') or geo_data.get('asn')
        
        # Reverse DNS
        info.reverse_dns = self._get_reverse_dns(ip)
        info.hostname = info.reverse_dns
        
        # Port scan (limited)
        info.open_ports = self._scan_common_ports(ip)
        
        # Threat detection
        threat_info = self._check_threat_lists(ip)
        info.is_proxy = threat_info.get('is_proxy', False)
        info.is_vpn = threat_info.get('is_vpn', False)
        info.is_tor = threat_info.get('is_tor', False)
        
        logger.info(f"IP intel gathered for {ip}")
        return info
    
    def _get_geolocation(self, ip: str) -> Optional[Dict]:
        """Get IP geolocation data"""
        for api_url in self.GEOIP_APIS:
            try:
                url = api_url.format(ip=ip)
                data = self.http.get_json(url)
                if data and data.get('status') != 'fail':
                    return data
            except:
                continue
        return None
    
    def _get_reverse_dns(self, ip: str) -> Optional[str]:
        """Get reverse DNS for IP"""
        try:
            return socket.gethostbyaddr(ip)[0]
        except:
            return None
    
    def _scan_common_ports(self, ip: str, timeout: float = 1.0) -> List[int]:
        """Scan common ports (fast scan)"""
        open_ports = []
        
        def check_port(port: int):
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(timeout)
                result = sock.connect_ex((ip, port))
                sock.close()
                if result == 0:
                    open_ports.append(port)
            except:
                pass
        
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=20) as executor:
            executor.map(check_port, self.COMMON_PORTS)
        
        return sorted(open_ports)
    
    def _check_threat_lists(self, ip: str) -> Dict:
        """Check IP against threat indicators"""
        result = {'is_proxy': False, 'is_vpn': False, 'is_tor': False}
        
        # Check known Tor exit nodes (simplified)
        tor_check_domains = [
            f"{'.'.join(reversed(ip.split('.')))}.tor.dan.me.uk"
        ]
        
        for domain in tor_check_domains:
            try:
                socket.gethostbyname(domain)
                result['is_tor'] = True
                break
            except:
                pass
        
        return result
    
    def bulk_lookup(self, ips: List[str]) -> List[IPInfo]:
        """Lookup multiple IPs"""
        results = []
        for ip in ips:
            if Validators.is_valid_ip(ip):
                results.append(self.gather(ip))
        return results


# ═══════════════════════════════════════════════════════════════════════════════
# EMAIL INTELLIGENCE - Email Analysis
# ═══════════════════════════════════════════════════════════════════════════════

class EmailIntel:
    """Email intelligence gathering"""
    
    FREE_EMAIL_PROVIDERS = {
        'gmail.com', 'yahoo.com', 'hotmail.com', 'outlook.com', 'aol.com',
        'icloud.com', 'mail.com', 'protonmail.com', 'zoho.com', 'yandex.com',
        'gmx.com', 'live.com', 'msn.com', 'me.com', 'inbox.com'
    }
    
    DISPOSABLE_DOMAINS = {
        'tempmail.com', 'guerrillamail.com', '10minutemail.com', 'mailinator.com',
        'throwaway.email', 'temp-mail.org', 'fakeinbox.com', 'getnada.com',
        'maildrop.cc', 'dispostable.com', 'yopmail.com', 'trashmail.com'
    }
    
    def __init__(self, http_client: HTTPClient, domain_intel: DomainIntel):
        self.http = http_client
        self.domain_intel = domain_intel
    
    def gather(self, email: str) -> EmailInfo:
        """Gather comprehensive email intelligence"""
        info = EmailInfo(email=email.lower())
        
        # Validate format
        info.is_valid_format = Validators.is_valid_email(email)
        if not info.is_valid_format:
            return info
        
        # Parse email
        parts = email.split('@')
        info.username = parts[0]
        info.domain = parts[1]
        
        # Check provider type
        info.is_free_provider = info.domain in self.FREE_EMAIL_PROVIDERS
        info.is_disposable = info.domain in self.DISPOSABLE_DOMAINS
        
        # Check MX records
        info.mx_exists = self._check_mx_exists(info.domain)
        
        # Search for breaches (using Have I Been Pwned style check)
        info.breaches = self._check_breaches(email)
        
        # Search for social profiles
        info.social_profiles = self._find_social_profiles(email, info.username)
        
        # Related domains
        info.related_domains = self._find_related_domains(info.domain)
        
        logger.info(f"Email intel gathered for {email}")
        return info
    
    def _check_mx_exists(self, domain: str) -> bool:
        """Check if domain has MX records"""
        if HAS_DNS:
            try:
                dns.resolver.resolve(domain, 'MX')
                return True
            except:
                return False
        else:
            # Fallback
            try:
                socket.gethostbyname(f"mail.{domain}")
                return True
            except:
                try:
                    socket.gethostbyname(domain)
                    return True
                except:
                    return False
    
    def _check_breaches(self, email: str) -> List[str]:
        """Check for known breaches (educational simulation)"""
        # Note: In production, use actual breach APIs like HIBP
        breaches = []
        
        # Hash-based check simulation
        email_hash = hashlib.sha256(email.lower().encode()).hexdigest()
        
        # This would normally query a breach database
        # For educational purposes, we return empty
        return breaches
    
    def _find_social_profiles(self, email: str, username: str) -> List[str]:
        """Find potential social media profiles"""
        profiles = []
        
        # Common social platforms to check
        platforms = {
            'GitHub': f"https://github.com/{username}",
            'Twitter': f"https://twitter.com/{username}",
            'LinkedIn': f"https://linkedin.com/in/{username}",
            'Instagram': f"https://instagram.com/{username}",
            'Facebook': f"https://facebook.com/{username}",
        }
        
        for platform, url in platforms.items():
            try:
                resp = self.http.get(url)
                if resp and resp.status_code == 200:
                    profiles.append(f"{platform}: {url}")
            except:
                pass
        
        return profiles
    
    def _find_related_domains(self, domain: str) -> List[str]:
        """Find related domains"""
        related = []
        
        # Check common TLD variations
        base = domain.rsplit('.', 1)[0]
        tlds = ['.com', '.net', '.org', '.io', '.co', '.info']
        
        for tld in tlds:
            test_domain = base + tld
            if test_domain != domain:
                try:
                    socket.gethostbyname(test_domain)
                    related.append(test_domain)
                except:
                    pass
        
        return related


# ═══════════════════════════════════════════════════════════════════════════════
# USERNAME INTELLIGENCE - Username Search
# ═══════════════════════════════════════════════════════════════════════════════

class UsernameIntel:
    """Username intelligence gathering across platforms"""
    
    PLATFORMS = {
        'GitHub': 'https://github.com/{username}',
        'Twitter': 'https://twitter.com/{username}',
        'Instagram': 'https://instagram.com/{username}',
        'Reddit': 'https://reddit.com/user/{username}',
        'TikTok': 'https://tiktok.com/@{username}',
        'YouTube': 'https://youtube.com/@{username}',
        'Pinterest': 'https://pinterest.com/{username}',
        'Tumblr': 'https://{username}.tumblr.com',
        'Medium': 'https://medium.com/@{username}',
        'DevTo': 'https://dev.to/{username}',
        'HackerNews': 'https://news.ycombinator.com/user?id={username}',
        'Keybase': 'https://keybase.io/{username}',
        'Telegram': 'https://t.me/{username}',
        'Twitch': 'https://twitch.tv/{username}',
        'SoundCloud': 'https://soundcloud.com/{username}',
        'Spotify': 'https://open.spotify.com/user/{username}',
        'Steam': 'https://steamcommunity.com/id/{username}',
        'Xbox': 'https://xboxgamertag.com/search/{username}',
        'PlayStation': 'https://psnprofiles.com/{username}',
        'Patreon': 'https://patreon.com/{username}',
        'Fiverr': 'https://fiverr.com/{username}',
        'Upwork': 'https://upwork.com/freelancers/~{username}',
        'Behance': 'https://behance.net/{username}',
        'Dribbble': 'https://dribbble.com/{username}',
        'Flickr': 'https://flickr.com/people/{username}',
        'Vimeo': 'https://vimeo.com/{username}',
        'Quora': 'https://quora.com/profile/{username}',
        'StackOverflow': 'https://stackoverflow.com/users/{username}',
        'GitLab': 'https://gitlab.com/{username}',
        'Bitbucket': 'https://bitbucket.org/{username}',
        'NPM': 'https://npmjs.com/~{username}',
        'PyPI': 'https://pypi.org/user/{username}',
        'DockerHub': 'https://hub.docker.com/u/{username}',
    }
    
    def __init__(self, http_client: HTTPClient):
        self.http = http_client
    
    def search(self, username: str) -> Dict[str, Dict]:
        """Search for username across platforms"""
        results = {}
        
        def check_platform(platform: str, url_template: str):
            url = url_template.format(username=username)
            try:
                resp = self.http.get(url, headers={'User-Agent': 'Mozilla/5.0'})
                if resp:
                    exists = resp.status_code == 200
                    results[platform] = {
                        'url': url,
                        'exists': exists,
                        'status_code': resp.status_code
                    }
            except Exception as e:
                results[platform] = {
                    'url': url,
                    'exists': False,
                    'error': str(e)
                }
        
        # Use threading for faster search
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=15) as executor:
            futures = []
            for platform, url_template in self.PLATFORMS.items():
                futures.append(executor.submit(check_platform, platform, url_template))
            
            for future in futures:
                try:
                    future.result(timeout=10)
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
                    'url': data['url']
                })
        
        return found


# ═══════════════════════════════════════════════════════════════════════════════
# PHONE INTELLIGENCE - Phone Number Analysis
# ═══════════════════════════════════════════════════════════════════════════════

class PhoneIntel:
    """Phone number intelligence gathering"""
    
    COUNTRY_CODES = {
        '1': 'US/Canada', '7': 'Russia', '20': 'Egypt', '27': 'South Africa',
        '30': 'Greece', '31': 'Netherlands', '32': 'Belgium', '33': 'France',
        '34': 'Spain', '36': 'Hungary', '39': 'Italy', '40': 'Romania',
        '41': 'Switzerland', '43': 'Austria', '44': 'UK', '45': 'Denmark',
        '46': 'Sweden', '47': 'Norway', '48': 'Poland', '49': 'Germany',
        '51': 'Peru', '52': 'Mexico', '53': 'Cuba', '54': 'Argentina',
        '55': 'Brazil', '56': 'Chile', '57': 'Colombia', '58': 'Venezuela',
        '60': 'Malaysia', '61': 'Australia', '62': 'Indonesia', '63': 'Philippines',
        '64': 'New Zealand', '65': 'Singapore', '66': 'Thailand', '81': 'Japan',
        '82': 'South Korea', '84': 'Vietnam', '86': 'China', '90': 'Turkey',
        '91': 'India', '92': 'Pakistan', '93': 'Afghanistan', '94': 'Sri Lanka',
        '95': 'Myanmar', '98': 'Iran', '212': 'Morocco', '213': 'Algeria',
        '216': 'Tunisia', '218': 'Libya', '220': 'Gambia', '221': 'Senegal',
        '234': 'Nigeria', '254': 'Kenya', '255': 'Tanzania', '256': 'Uganda',
        '260': 'Zambia', '263': 'Zimbabwe', '880': 'Bangladesh', '886': 'Taiwan',
        '966': 'Saudi Arabia', '971': 'UAE', '972': 'Israel', '974': 'Qatar',
    }
    
    def __init__(self, http_client: HTTPClient):
        self.http = http_client
    
    def analyze(self, phone: str) -> Dict:
        """Analyze phone number"""
        # Clean the number
        cleaned = re.sub(r'[\s\-\(\)\.]', '', phone)
        if cleaned.startswith('+'):
            cleaned = cleaned[1:]
        
        result = {
            'original': phone,
            'cleaned': cleaned,
            'valid': False,
            'country': None,
            'country_code': None,
            'carrier': None,
            'line_type': None,
            'formatted': None
        }
        
        if not cleaned.isdigit() or len(cleaned) < 7:
            return result
        
        result['valid'] = True
        
        # Detect country code
        for code, country in sorted(self.COUNTRY_CODES.items(), key=lambda x: -len(x[0])):
            if cleaned.startswith(code):
                result['country_code'] = code
                result['country'] = country
                break
        
        # Format number
        if result['country_code']:
            national = cleaned[len(result['country_code']):]
            result['formatted'] = f"+{result['country_code']} {national}"
        else:
            result['formatted'] = cleaned
        
        # Determine line type (basic heuristic)
        if result['country_code'] == '1':  # US/Canada
            area_code = cleaned[1:4] if len(cleaned) > 4 else ''
            # Mobile prefixes (simplified)
            result['line_type'] = 'Mobile/Landline'
        
        return result


# ═══════════════════════════════════════════════════════════════════════════════
# HASH INTELLIGENCE - Hash Analysis
# ═══════════════════════════════════════════════════════════════════════════════

class HashIntel:
    """Hash intelligence and lookup"""
    
    def __init__(self, http_client: HTTPClient):
        self.http = http_client
    
    def analyze(self, hash_str: str) -> Dict:
        """Analyze hash"""
        is_valid, hash_type = Validators.is_valid_hash(hash_str)
        
        result = {
            'hash': hash_str,
            'valid': is_valid,
            'type': hash_type,
            'length': len(hash_str),
            'found_in_databases': [],
            'possible_plaintext': None,
            'malware_match': False
        }
        
        if not is_valid:
            return result
        
        # Check VirusTotal (would need API key in production)
        # Check hash databases
        result['found_in_databases'] = self._check_hash_databases(hash_str, hash_type)
        
        return result
    
    def _check_hash_databases(self, hash_str: str, hash_type: str) -> List[str]:
        """Check hash against known databases"""
        found = []
        
        # In production, this would query:
        # - VirusTotal
        # - MalwareBazaar
        # - Hybrid Analysis
        # - Any.run
        # - Hash lookup databases
        
        return found
    
    def calculate_hashes(self, text: str) -> Dict[str, str]:
        """Calculate multiple hash types for text"""
        data = text.encode('utf-8')
        return {
            'MD5': hashlib.md5(data).hexdigest(),
            'SHA1': hashlib.sha1(data).hexdigest(),
            'SHA256': hashlib.sha256(data).hexdigest(),
            'SHA512': hashlib.sha512(data).hexdigest()
        }
    
    def calculate_file_hashes(self, filepath: str) -> Dict[str, str]:
        """Calculate hashes for a file"""
        hashes = {
            'MD5': hashlib.md5(),
            'SHA1': hashlib.sha1(),
            'SHA256': hashlib.sha256(),
            'SHA512': hashlib.sha512()
        }
        
        try:
            with open(filepath, 'rb') as f:
                for chunk in iter(lambda: f.read(8192), b''):
                    for h in hashes.values():
                        h.update(chunk)
            
            return {name: h.hexdigest() for name, h in hashes.items()}
        except Exception as e:
            return {'error': str(e)}


# ═══════════════════════════════════════════════════════════════════════════════
# URL INTELLIGENCE - URL Analysis
# ═══════════════════════════════════════════════════════════════════════════════

class URLIntel:
    """URL intelligence and analysis"""
    
    SHORTENERS = {
        'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd',
        'buff.ly', 'adf.ly', 'j.mp', 'tr.im', 'cli.gs', 'short.to',
        'budurl.com', 'ping.fm', 'post.ly', 'just.as', 'bkite.com',
        'snipr.com', 'fic.kr', 'loopt.us', 'doiop.com', 'short.ie',
        'kl.am', 'wp.me', 'rubyurl.com', 'om.ly', 'to.ly', 'bit.do',
        'lnkd.in', 'db.tt', 'qr.ae', 'cur.lv', 'ity.im', 'q.gs',
        'po.st', 'bc.vc', 'twitthis.com', 'u.teleportme.com', 'v.gd'
    }
    
    def __init__(self, http_client: HTTPClient, domain_intel: DomainIntel):
        self.http = http_client
        self.domain_intel = domain_intel
    
    def analyze(self, url: str) -> Dict:
        """Analyze URL"""
        result = {
            'url': url,
            'valid': Validators.is_valid_url(url),
            'parsed': None,
            'is_shortened': False,
            'final_url': None,
            'redirects': [],
            'domain_info': None,
            'status_code': None,
            'content_type': None,
            'server': None,
            'ssl_valid': None,
            'threat_indicators': []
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
            'fragment': parsed.fragment
        }
        
        # Check if shortened
        domain = parsed.netloc.lower()
        result['is_shortened'] = any(s in domain for s in self.SHORTENERS)
        
        # Follow redirects
        result['redirects'], result['final_url'] = self._follow_redirects(url)
        
        # Get response info
        try:
            resp = self.http.get(url, headers={'User-Agent': 'Mozilla/5.0'})
            if resp:
                result['status_code'] = resp.status_code
                result['content_type'] = resp.headers.get('Content-Type')
                result['server'] = resp.headers.get('Server')
        except:
            pass
        
        # SSL check
        if parsed.scheme == 'https':
            ssl_info = self.domain_intel._get_ssl_info(parsed.netloc)
            result['ssl_valid'] = ssl_info.get('valid', False)
        
        # Threat indicators
        result['threat_indicators'] = self._check_threat_indicators(url, result)
        
        return result
    
    def _follow_redirects(self, url: str, max_redirects: int = 10) -> Tuple[List[str], str]:
        """Follow URL redirects"""
        redirects = []
        current_url = url
        
        for _ in range(max_redirects):
            try:
                resp = self.http.session.head(current_url, allow_redirects=False, timeout=5)
                
                if resp.status_code in [301, 302, 303, 307, 308]:
                    next_url = resp.headers.get('Location')
                    if next_url:
                        if not next_url.startswith('http'):
                            next_url = urllib.parse.urljoin(current_url, next_url)
                        redirects.append(next_url)
                        current_url = next_url
                    else:
                        break
                else:
                    break
            except:
                break
        
        return redirects, current_url
    
    def _check_threat_indicators(self, url: str, analysis: Dict) -> List[str]:
        """Check for threat indicators in URL"""
        indicators = []
        
        url_lower = url.lower()
        
        # Suspicious patterns
        if re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', url):
            indicators.append("Contains IP address instead of domain")
        
        if '@' in url:
            indicators.append("Contains @ symbol (possible credential phishing)")
        
        if url_lower.count('.') > 5:
            indicators.append("Excessive subdomains")
        
        if len(url) > 200:
            indicators.append("Unusually long URL")
        
        if analysis.get('is_shortened'):
            indicators.append("URL shortener used (destination hidden)")
        
        if len(analysis.get('redirects', [])) > 3:
            indicators.append(f"Multiple redirects ({len(analysis['redirects'])})")
        
        # Suspicious keywords
        suspicious_keywords = ['login', 'signin', 'account', 'verify', 'secure', 
                             'update', 'confirm', 'banking', 'paypal', 'amazon']
        for keyword in suspicious_keywords:
            if keyword in url_lower and analysis['parsed']['domain'] not in url_lower:
                indicators.append(f"Suspicious keyword in URL: {keyword}")
                break
        
        return indicators


# ═══════════════════════════════════════════════════════════════════════════════
# DATABASE - Persistent Storage
# ═══════════════════════════════════════════════════════════════════════════════

class IntelDatabase:
    """SQLite database for intelligence storage"""
    
    def __init__(self, db_path: str = "mdintel.db"):
        self.db_path = db_path
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self.lock = threading.Lock()
        self._init_db()
    
    def _init_db(self):
        """Initialize database tables"""
        with self.lock:
            cursor = self.conn.cursor()
            
            cursor.execute('''CREATE TABLE IF NOT EXISTS intel_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                query TEXT,
                intel_type TEXT,
                timestamp REAL,
                data TEXT,
                sources TEXT,
                threat_level TEXT,
                confidence REAL
            )''')
            
            cursor.execute('''CREATE TABLE IF NOT EXISTS search_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                query TEXT,
                intel_type TEXT,
                timestamp REAL,
                results_count INTEGER
            )''')
            
            cursor.execute('''CREATE INDEX IF NOT EXISTS idx_query ON intel_results(query)''')
            cursor.execute('''CREATE INDEX IF NOT EXISTS idx_type ON intel_results(intel_type)''')
            
            self.conn.commit()
    
    def store_result(self, result: IntelResult):
        """Store intelligence result"""
        with self.lock:
            cursor = self.conn.cursor()
            cursor.execute('''INSERT INTO intel_results 
                (query, intel_type, timestamp, data, sources, threat_level, confidence)
                VALUES (?, ?, ?, ?, ?, ?, ?)''',
                (result.query, result.intel_type.value, result.timestamp,
                 json.dumps(result.data), json.dumps(result.sources),
                 result.threat_level.value, result.confidence))
            self.conn.commit()
    
    def get_results(self, query: str = None, intel_type: str = None, limit: int = 100) -> List[Dict]:
        """Get stored results"""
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
            
            sql += ' ORDER BY timestamp DESC LIMIT ?'
            params.append(limit)
            
            cursor.execute(sql, params)
            columns = [d[0] for d in cursor.description]
            
            results = []
            for row in cursor.fetchall():
                result = dict(zip(columns, row))
                result['data'] = json.loads(result['data'])
                result['sources'] = json.loads(result['sources'])
                results.append(result)
            
            return results
    
    def log_search(self, query: str, intel_type: str, results_count: int):
        """Log search to history"""
        with self.lock:
            cursor = self.conn.cursor()
            cursor.execute('''INSERT INTO search_history 
                (query, intel_type, timestamp, results_count)
                VALUES (?, ?, ?, ?)''',
                (query, intel_type, time.time(), results_count))
            self.conn.commit()
    
    def get_search_history(self, limit: int = 50) -> List[Dict]:
        """Get search history"""
        with self.lock:
            cursor = self.conn.cursor()
            cursor.execute('SELECT * FROM search_history ORDER BY timestamp DESC LIMIT ?', (limit,))
            columns = [d[0] for d in cursor.description]
            return [dict(zip(columns, row)) for row in cursor.fetchall()]
    
    def get_stats(self) -> Dict:
        """Get database statistics"""
        with self.lock:
            cursor = self.conn.cursor()
            
            cursor.execute('SELECT COUNT(*) FROM intel_results')
            total_results = cursor.fetchone()[0]
            
            cursor.execute('SELECT intel_type, COUNT(*) FROM intel_results GROUP BY intel_type')
            by_type = dict(cursor.fetchall())
            
            cursor.execute('SELECT COUNT(*) FROM search_history')
            total_searches = cursor.fetchone()[0]
            
            return {
                'total_results': total_results,
                'by_type': by_type,
                'total_searches': total_searches
            }
    
    def close(self):
        self.conn.close()


# ═══════════════════════════════════════════════════════════════════════════════
# MAIN ORCHESTRATOR - MDIntel
# ═══════════════════════════════════════════════════════════════════════════════

class MDIntel:
    """Main OSINT Framework orchestrator"""
    
    def __init__(self, config: Dict = None):
        self.config = config or {}
        
        # Initialize HTTP client
        self.http = HTTPClient(
            timeout=self.config.get('timeout', 15),
            retries=self.config.get('retries', 3)
        )
        
        # Initialize modules
        self.domain_intel = DomainIntel(self.http)
        self.ip_intel = IPIntel(self.http)
        self.email_intel = EmailIntel(self.http, self.domain_intel)
        self.username_intel = UsernameIntel(self.http)
        self.phone_intel = PhoneIntel(self.http)
        self.hash_intel = HashIntel(self.http)
        self.url_intel = URLIntel(self.http, self.domain_intel)
        
        # Initialize database
        self.database = IntelDatabase(self.config.get('db_path', 'mdintel.db'))
        
        logger.info("🔍 MDIntel OSINT Framework initialized")
    
    def investigate(self, query: str, intel_type: IntelType = None) -> IntelResult:
        """Main investigation method - auto-detects type if not specified"""
        query = query.strip()
        
        # Auto-detect type
        if intel_type is None:
            intel_type = Validators.detect_intel_type(query)
        
        logger.info(f"Investigating: {query} (Type: {intel_type.value})")
        
        # Gather intelligence based on type
        data = {}
        sources = []
        
        if intel_type == IntelType.DOMAIN:
            domain_info = self.domain_intel.gather(query)
            data = asdict(domain_info)
            sources = ['DNS', 'WHOIS', 'SSL', 'HTTP']
            
        elif intel_type == IntelType.IP_ADDRESS:
            ip_info = self.ip_intel.gather(query)
            data = asdict(ip_info)
            sources = ['GeoIP', 'DNS', 'PortScan']
            
        elif intel_type == IntelType.EMAIL:
            email_info = self.email_intel.gather(query)
            data = asdict(email_info)
            sources = ['DNS', 'MX', 'SocialMedia']
            
        elif intel_type == IntelType.USERNAME:
            profiles = self.username_intel.search(query)
            found = [p for p, d in profiles.items() if d.get('exists')]
            data = {'username': query, 'profiles': profiles, 'found_count': len(found)}
            sources = ['SocialMedia']
            
        elif intel_type == IntelType.PHONE:
            phone_info = self.phone_intel.analyze(query)
            data = phone_info
            sources = ['PhoneDB']
            
        elif intel_type == IntelType.HASH:
            hash_info = self.hash_intel.analyze(query)
            data = hash_info
            sources = ['HashDB']
            
        elif intel_type == IntelType.URL:
            url_info = self.url_intel.analyze(query)
            data = url_info
            sources = ['HTTP', 'SSL', 'DNS']
        
        # Create result
        result = IntelResult(
            query=query,
            intel_type=intel_type,
            timestamp=time.time(),
            data=data,
            sources=sources,
            threat_level=self._assess_threat(data, intel_type),
            confidence=0.8
        )
        
        # Store result
        self.database.store_result(result)
        self.database.log_search(query, intel_type.value, 1)
        
        return result
    
    def _assess_threat(self, data: Dict, intel_type: IntelType) -> ThreatLevel:
        """Assess threat level from gathered data"""
        if intel_type == IntelType.IP_ADDRESS:
            if data.get('is_tor') or data.get('is_proxy'):
                return ThreatLevel.MEDIUM
            if data.get('is_private'):
                return ThreatLevel.SAFE
                
        elif intel_type == IntelType.EMAIL:
            if data.get('is_disposable'):
                return ThreatLevel.MEDIUM
            if data.get('breaches'):
                return ThreatLevel.HIGH
                
        elif intel_type == IntelType.URL:
            if data.get('threat_indicators'):
                if len(data['threat_indicators']) > 2:
                    return ThreatLevel.HIGH
                return ThreatLevel.MEDIUM
        
        return ThreatLevel.UNKNOWN
    
    def bulk_investigate(self, queries: List[str]) -> List[IntelResult]:
        """Investigate multiple queries"""
        results = []
        for query in queries:
            try:
                result = self.investigate(query)
                results.append(result)
            except Exception as e:
                logger.error(f"Failed to investigate {query}: {e}")
        return results
    
    def export_results(self, filepath: str, format: str = 'json'):
        """Export all results to file"""
        results = self.database.get_results(limit=10000)
        
        if format == 'json':
            with open(filepath, 'w') as f:
                json.dump(results, f, indent=2, default=str)
        elif format == 'csv':
            import csv
            with open(filepath, 'w', newline='') as f:
                if results:
                    writer = csv.DictWriter(f, fieldnames=results[0].keys())
                    writer.writeheader()
                    writer.writerows(results)
        
        logger.info(f"Exported {len(results)} results to {filepath}")
    
    def get_stats(self) -> Dict:
        """Get framework statistics"""
        return {
            'version': __version__,
            'author': __author__,
            'database': self.database.get_stats()
        }
    
    def generate_report(self, result: IntelResult) -> str:
        """Generate text report for a result"""
        report = f"""
╔══════════════════════════════════════════════════════════════════════════════╗
║                    MDIntel Investigation Report                              ║
║                    © 2026 MD ABU SHALEM ALAM                                 ║
╚══════════════════════════════════════════════════════════════════════════════╝

Query: {result.query}
Type: {result.intel_type.value}
Timestamp: {datetime.fromtimestamp(result.timestamp).strftime('%Y-%m-%d %H:%M:%S')}
Threat Level: {result.threat_level.value}
Sources: {', '.join(result.sources)}

═══════════════════════════════════════════════════════════════════════════════
DATA
═══════════════════════════════════════════════════════════════════════════════
{json.dumps(result.data, indent=2, default=str)}

═══════════════════════════════════════════════════════════════════════════════
                         https://abushalem.site
═══════════════════════════════════════════════════════════════════════════════
"""
        return report
    
    def cleanup(self):
        """Cleanup resources"""
        self.database.close()
        logger.info("MDIntel shutdown complete")


# ═══════════════════════════════════════════════════════════════════════════════
# CLI INTERFACE
# ═══════════════════════════════════════════════════════════════════════════════

def main():
    """Main CLI interface"""
    print("""
╔══════════════════════════════════════════════════════════════════════════════╗
║                                                                              ║
║   ███╗   ███╗██████╗ ██╗███╗   ██╗████████╗███████╗██╗                       ║
║   ████╗ ████║██╔══██╗██║████╗  ██║╚══██╔══╝██╔════╝██║                       ║
║   ██╔████╔██║██║  ██║██║██╔██╗ ██║   ██║   █████╗  ██║                       ║
║   ██║╚██╔╝██║██║  ██║██║██║╚██╗██║   ██║   ██╔══╝  ██║                       ║
║   ██║ ╚═╝ ██║██████╔╝██║██║ ╚████║   ██║   ███████╗███████╗                  ║
║   ╚═╝     ╚═╝╚═════╝ ╚═╝╚═╝  ╚═══╝   ╚═╝   ╚══════╝╚══════╝                  ║
║                                                                              ║
║              🔍 Open Source Intelligence Framework v1.0 🔍                   ║
║                                                                              ║
║   Copyright © 2026 MD ABU SHALEM ALAM | https://abushalem.site               ║
║   ALL RIGHTS RESERVED - Educational Purpose Only                             ║
║                                                                              ║
╚══════════════════════════════════════════════════════════════════════════════╝
    """)
    
    intel = MDIntel()
    
    while True:
        print("\n" + "═"*70)
        print("MAIN MENU")
        print("═"*70)
        print("1.  Quick Investigate (Auto-detect type)")
        print("2.  Domain Intelligence")
        print("3.  IP Address Intelligence")
        print("4.  Email Intelligence")
        print("5.  Username Search")
        print("6.  Phone Number Lookup")
        print("7.  URL Analysis")
        print("8.  Hash Lookup")
        print("9.  Calculate Hashes")
        print("10. View Search History")
        print("11. Export Results")
        print("12. View Statistics")
        print("0.  Exit")
        print("═"*70)
        
        choice = input("\nEnter choice: ").strip()
        
        try:
            if choice == "1":
                query = input("Enter query (domain/IP/email/username/URL): ").strip()
                if query:
                    result = intel.investigate(query)
                    print(intel.generate_report(result))
                    
            elif choice == "2":
                domain = input("Enter domain: ").strip()
                if domain:
                    result = intel.investigate(domain, IntelType.DOMAIN)
                    print(intel.generate_report(result))
                    
            elif choice == "3":
                ip = input("Enter IP address: ").strip()
                if ip:
                    result = intel.investigate(ip, IntelType.IP_ADDRESS)
                    print(intel.generate_report(result))
                    
            elif choice == "4":
                email = input("Enter email address: ").strip()
                if email:
                    result = intel.investigate(email, IntelType.EMAIL)
                    print(intel.generate_report(result))
                    
            elif choice == "5":
                username = input("Enter username: ").strip()
                if username:
                    print("\n🔍 Searching across 30+ platforms...")
                    result = intel.investigate(username, IntelType.USERNAME)
                    
                    # Show found profiles
                    profiles = result.data.get('profiles', {})
                    found = [(p, d) for p, d in profiles.items() if d.get('exists')]
                    
                    print(f"\n✅ Found on {len(found)} platforms:")
                    for platform, data in found:
                        print(f"   • {platform}: {data['url']}")
                    
                    not_found = len(profiles) - len(found)
                    print(f"\n❌ Not found on {not_found} platforms")
                    
            elif choice == "6":
                phone = input("Enter phone number: ").strip()
                if phone:
                    result = intel.investigate(phone, IntelType.PHONE)
                    print(intel.generate_report(result))
                    
            elif choice == "7":
                url = input("Enter URL: ").strip()
                if url:
                    result = intel.investigate(url, IntelType.URL)
                    print(intel.generate_report(result))
                    
                    # Show threat indicators
                    indicators = result.data.get('threat_indicators', [])
                    if indicators:
                        print("\n⚠️ Threat Indicators:")
                        for ind in indicators:
                            print(f"   • {ind}")
                    
            elif choice == "8":
                hash_str = input("Enter hash (MD5/SHA1/SHA256): ").strip()
                if hash_str:
                    result = intel.investigate(hash_str, IntelType.HASH)
                    print(intel.generate_report(result))
                    
            elif choice == "9":
                text = input("Enter text to hash: ").strip()
                if text:
                    hashes = intel.hash_intel.calculate_hashes(text)
                    print("\n📊 Hash Results:")
                    for algo, hash_val in hashes.items():
                        print(f"   {algo}: {hash_val}")
                    
            elif choice == "10":
                history = intel.database.get_search_history(limit=20)
                print(f"\n📋 Recent Searches ({len(history)}):")
                for h in history:
                    ts = datetime.fromtimestamp(h['timestamp']).strftime('%Y-%m-%d %H:%M')
                    print(f"   [{ts}] {h['intel_type']}: {h['query']}")
                    
            elif choice == "11":
                filepath = input("Enter export filepath (default: intel_export.json): ").strip()
                if not filepath:
                    filepath = "intel_export.json"
                intel.export_results(filepath)
                print(f"✅ Results exported to {filepath}")
                
            elif choice == "12":
                stats = intel.get_stats()
                print(f"\n📊 Statistics:")
                print(f"   Version: {stats['version']}")
                print(f"   Total Results: {stats['database']['total_results']}")
                print(f"   Total Searches: {stats['database']['total_searches']}")
                print(f"   By Type: {stats['database']['by_type']}")
                
            elif choice == "0":
                intel.cleanup()
                print("\n👋 Goodbye! Stay curious!")
                break
                
            else:
                print("Invalid choice")
                
        except KeyboardInterrupt:
            print("\n\nInterrupted by user")
            intel.cleanup()
            break
        except Exception as e:
            logger.error(f"Error: {e}")
            print(f"❌ Error: {e}")


if __name__ == "__main__":
    main()
