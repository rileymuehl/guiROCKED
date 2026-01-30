"""
Utility Helper Functions for ROCKED
"""

import re
from urllib.parse import urlparse, urlunparse
from typing import Optional, Dict, List
import html


def validate_url(url: str) -> tuple[bool, str]:
    """
    Validate and normalize a URL.

    Args:
        url: URL string to validate

    Returns:
        Tuple of (is_valid, normalized_url or error_message)
    """
    if not url:
        return False, "URL cannot be empty"

    # Add scheme if missing
    if not url.startswith(('http://', 'https://')):
        url = 'https://' + url

    try:
        parsed = urlparse(url)

        # Check for valid scheme
        if parsed.scheme not in ['http', 'https']:
            return False, f"Invalid scheme: {parsed.scheme}"

        # Check for valid netloc (domain)
        if not parsed.netloc:
            return False, "Missing domain/host"

        # Basic domain validation
        domain = parsed.netloc.split(':')[0]  # Remove port if present
        if not re.match(r'^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)*$', domain):
            # Check if it's an IP address
            if not re.match(r'^(\d{1,3}\.){3}\d{1,3}$', domain):
                return False, f"Invalid domain format: {domain}"

        # Rebuild URL
        normalized = urlunparse((
            parsed.scheme,
            parsed.netloc,
            parsed.path or '/',
            parsed.params,
            parsed.query,
            ''  # Remove fragment
        ))

        return True, normalized

    except Exception as e:
        return False, f"URL parsing error: {str(e)}"


def sanitize_output(text: str, max_length: int = 500) -> str:
    """
    Sanitize output text for safe display.

    Args:
        text: Text to sanitize
        max_length: Maximum length of output

    Returns:
        Sanitized text
    """
    if not text:
        return ""

    # Remove or escape potentially harmful characters
    text = html.escape(text)

    # Truncate if too long
    if len(text) > max_length:
        text = text[:max_length] + "..."

    # Remove control characters except newlines and tabs
    text = re.sub(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]', '', text)

    return text


def extract_domain(url: str) -> Optional[str]:
    """Extract domain from URL."""
    try:
        parsed = urlparse(url if url.startswith('http') else 'https://' + url)
        return parsed.netloc.split(':')[0]
    except:
        return None


def extract_ip(hostname: str) -> Optional[str]:
    """Extract IP address if hostname is an IP."""
    ip_pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
    if re.match(ip_pattern, hostname):
        return hostname
    return None


def format_size(size_bytes: int) -> str:
    """Format byte size to human readable format."""
    for unit in ['B', 'KB', 'MB', 'GB']:
        if size_bytes < 1024:
            return f"{size_bytes:.1f} {unit}"
        size_bytes /= 1024
    return f"{size_bytes:.1f} TB"


def format_time(seconds: float) -> str:
    """Format seconds to human readable format."""
    if seconds < 1:
        return f"{seconds*1000:.0f}ms"
    elif seconds < 60:
        return f"{seconds:.1f}s"
    else:
        minutes = int(seconds // 60)
        secs = seconds % 60
        return f"{minutes}m {secs:.0f}s"


def parse_http_response(response_text: str) -> Dict:
    """Parse HTTP response and extract useful information."""
    result = {
        'title': None,
        'forms': [],
        'links': [],
        'scripts': [],
        'comments': [],
        'emails': [],
        'tokens': []
    }

    # Extract title
    title_match = re.search(r'<title[^>]*>([^<]+)</title>', response_text, re.IGNORECASE)
    if title_match:
        result['title'] = title_match.group(1).strip()

    # Extract forms
    forms = re.findall(r'<form[^>]*>(.*?)</form>', response_text, re.IGNORECASE | re.DOTALL)
    for form in forms:
        form_data = {
            'inputs': re.findall(r'<input[^>]+name=["\']([^"\']+)["\']', form, re.IGNORECASE),
            'action': re.search(r'action=["\']([^"\']+)["\']', form, re.IGNORECASE)
        }
        if form_data['action']:
            form_data['action'] = form_data['action'].group(1)
        result['forms'].append(form_data)

    # Extract links
    result['links'] = re.findall(r'href=["\']([^"\']+)["\']', response_text, re.IGNORECASE)

    # Extract scripts
    result['scripts'] = re.findall(r'src=["\']([^"\']+\.js[^"\']*)["\']', response_text, re.IGNORECASE)

    # Extract HTML comments
    result['comments'] = re.findall(r'<!--(.*?)-->', response_text, re.DOTALL)

    # Extract emails
    result['emails'] = list(set(re.findall(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', response_text)))

    # Extract potential tokens (CSRF, API keys, etc.)
    token_patterns = [
        r'csrf[_-]?token["\']?\s*[:=]\s*["\']([^"\']+)["\']',
        r'api[_-]?key["\']?\s*[:=]\s*["\']([^"\']+)["\']',
        r'token["\']?\s*[:=]\s*["\']([^"\']{20,})["\']',
        r'secret["\']?\s*[:=]\s*["\']([^"\']+)["\']'
    ]
    for pattern in token_patterns:
        matches = re.findall(pattern, response_text, re.IGNORECASE)
        result['tokens'].extend(matches)

    return result


def generate_wordlist(base_words: List[str], mutations: bool = True) -> List[str]:
    """Generate wordlist with optional mutations."""
    words = list(base_words)

    if mutations:
        for word in base_words:
            # Add common variations
            words.append(word.upper())
            words.append(word.capitalize())
            words.append(word + '1')
            words.append(word + '123')
            words.append(word + '_backup')
            words.append(word + '_old')
            words.append(word + '_new')
            words.append(word + '_test')
            words.append('_' + word)
            words.append('.' + word)

    return list(set(words))


def is_private_ip(ip: str) -> bool:
    """Check if IP address is private/internal."""
    private_ranges = [
        r'^10\.',
        r'^172\.(1[6-9]|2[0-9]|3[0-1])\.',
        r'^192\.168\.',
        r'^127\.',
        r'^169\.254\.',
        r'^::1$',
        r'^fc00:',
        r'^fe80:'
    ]

    for pattern in private_ranges:
        if re.match(pattern, ip):
            return True
    return False


def detect_waf_response(response_text: str, status_code: int) -> Optional[str]:
    """Detect WAF from response characteristics."""
    waf_signatures = {
        'Cloudflare': ['cloudflare', 'cf-ray', 'cloudflare-nginx'],
        'AWS WAF': ['awswaf', 'x-amzn-requestid'],
        'Akamai': ['akamai', 'akamaighost'],
        'Imperva': ['incapsula', 'visid_incap', '_incap_'],
        'ModSecurity': ['mod_security', 'modsecurity'],
        'F5 BIG-IP': ['bigip', 'f5-', 'ts='],
        'Sucuri': ['sucuri', 'x-sucuri-id'],
        'Barracuda': ['barracuda', 'barra_counter'],
        'Citrix': ['citrix', 'ns_af'],
        'Fortinet': ['fortigate', 'fortiWeb']
    }

    response_lower = response_text.lower()

    for waf_name, signatures in waf_signatures.items():
        for sig in signatures:
            if sig.lower() in response_lower:
                return waf_name

    # Check for generic WAF behavior
    if status_code == 403 and any(kw in response_lower for kw in ['blocked', 'forbidden', 'access denied']):
        return 'Unknown WAF (403 Blocked)'

    return None


class RateLimiter:
    """Simple rate limiter for requests."""

    def __init__(self, requests_per_second: float = 10):
        self.min_interval = 1.0 / requests_per_second
        self.last_request = 0

    def wait(self):
        """Wait if necessary to respect rate limit."""
        import time
        now = time.time()
        elapsed = now - self.last_request
        if elapsed < self.min_interval:
            time.sleep(self.min_interval - elapsed)
        self.last_request = time.time()
