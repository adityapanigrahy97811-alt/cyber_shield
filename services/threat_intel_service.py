"""
CyberShield 2.0 - Threat Intelligence Service
=============================================
Provides real-time domain reputation, DNS infrastructure analysis,
and threat intelligence indicators without fetching or executing target URLs.
Supports optional VirusTotal API integration via environment variable.
"""

import os
import socket
import logging
from urllib.parse import urlparse
from datetime import datetime

logger = logging.getLogger(__name__)

# In-memory lookup cache to prevent redundant queries
_INTEL_CACHE = {}

HIGH_RISK_TLDS = {
    '.tk', '.ml', '.cf', '.ga', '.xyz', '.info', '.top',
    '.click', '.link', '.work', '.date', '.racing', '.download',
    '.stream', '.gdn', '.bid', '.trade', '.webcam', '.party'
}

SUSPICIOUS_PORTS = {8080, 8888, 4444, 6667, 3128, 1080, 9999, 1337}


def get_threat_intelligence(url: str) -> dict:
    """
    Perform passive threat intelligence lookup for a given URL.
    Does NOT connect to HTTP server or fetch web content (SSRF-safe).
    """
    normalized_url = str(url).strip()
    if not normalized_url.startswith(('http://', 'https://')):
        url_to_parse = 'http://' + normalized_url
    else:
        url_to_parse = normalized_url

    try:
        parsed = urlparse(url_to_parse)
        hostname = parsed.hostname or ''
        port = parsed.port
        scheme = parsed.scheme
    except Exception as e:
        logger.warning(f"Error parsing URL for threat intel: {e}")
        hostname = ''
        port = None
        scheme = 'unknown'

    if not hostname:
        return {
            'status': 'error',
            'provider': 'CyberShield Threat Intelligence',
            'message': 'Invalid hostname for intelligence lookup.',
            'last_checked': datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        }

    # Check cache first
    cache_key = f"{scheme}://{hostname}:{port}" if port else f"{scheme}://{hostname}"
    if cache_key in _INTEL_CACHE:
        return _INTEL_CACHE[cache_key]

    # 1. DNS Infrastructure Resolution
    resolved_ips = []
    dns_status = 'unresolved'
    try:
        # Fast DNS lookup with 2-second timeout
        socket.setdefaulttimeout(2.0)
        addr_info = socket.getaddrinfo(hostname, None, family=socket.AF_INET, proto=socket.IPPROTO_TCP)
        resolved_ips = list(set([item[4][0] for item in addr_info]))
        if resolved_ips:
            dns_status = 'resolved'
    except Exception:
        dns_status = 'unresolved'

    # 2. Port & Protocol Security Indicators
    has_suspicious_port = port in SUSPICIOUS_PORTS if port else False
    is_https = scheme == 'https'

    # 3. Domain Suffix Reputation
    tld_flag = any(hostname.lower().endswith(tld) for tld in HIGH_RISK_TLDS)
    tld_reputation = 'high_risk' if tld_flag else 'standard'

    # 4. Optional VirusTotal API Integration
    vt_api_key = os.environ.get('VIRUSTOTAL_API_KEY')
    vt_data = None
    provider_name = 'CyberShield Heuristics & DNS Infrastructure'

    if vt_api_key:
        provider_name = 'VirusTotal v3 & CyberShield Engine'
        try:
            import requests
            import base64
            # VirusTotal URL ID is URL-safe base64 without padding
            url_id = base64.urlsafe_b64encode(normalized_url.encode()).decode().strip("=")
            headers = {"x-apikey": vt_api_key}
            vt_res = requests.get(
                f"https://www.virustotal.com/api/v3/urls/{url_id}",
                headers=headers,
                timeout=3.0
            )
            if vt_res.status_code == 200:
                stats = vt_res.json().get('data', {}).get('attributes', {}).get('last_analysis_stats', {})
                vt_data = {
                    'malicious_votes': stats.get('malicious', 0),
                    'suspicious_votes': stats.get('suspicious', 0),
                    'harmless_votes': stats.get('harmless', 0),
                    'undetected_votes': stats.get('undetected', 0)
                }
        except Exception as vt_err:
            logger.info(f"VirusTotal lookup skipped or timed out: {vt_err}")

    # Compile Intelligence Verdict
    risk_indicators = []
    if dns_status == 'unresolved':
        risk_indicators.append("Domain does not resolve to an active DNS A-record (possible throwaway/DGA).")
    if tld_flag:
        risk_indicators.append("Domain uses an abuse-prone top-level domain flagged in cyber threat feeds.")
    if has_suspicious_port:
        risk_indicators.append(f"Connection targets unusual high port ({port}), commonly used by C2 or reverse shells.")
    if not is_https:
        risk_indicators.append("Unencrypted cleartext transport (HTTP).")

    intel_result = {
        'status': 'active',
        'provider': provider_name,
        'hostname': hostname,
        'dns_status': dns_status,
        'resolved_ips': resolved_ips[:3],
        'primary_ip': resolved_ips[0] if resolved_ips else 'N/A',
        'tld_reputation': tld_reputation,
        'has_suspicious_port': has_suspicious_port,
        'port': port or (443 if is_https else 80),
        'protocol': 'HTTPS (TLS Encrypted)' if is_https else 'HTTP (Unencrypted)',
        'risk_indicators': risk_indicators,
        'virustotal': vt_data,
        'last_checked': datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    }

    _INTEL_CACHE[cache_key] = intel_result
    return intel_result
