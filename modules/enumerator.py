"""
Enumeration Module for ROCKED
Performs directory enumeration, port scanning, header analysis, and more.
"""

import requests
import socket
import ssl
import re
import threading
from typing import Dict, Callable, List, Optional, Set
from urllib.parse import urlparse, urljoin
from concurrent.futures import ThreadPoolExecutor, as_completed
import time


class Enumerator:
    """Performs web and network enumeration."""

    def __init__(self):
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        })
        self.timeout = 5
        self.stop_flag = False
        self._lock = threading.Lock()

        # Common directories for enumeration
        self.common_dirs = [
            'admin', 'administrator', 'login', 'wp-admin', 'wp-login.php',
            'admin.php', 'administrator.php', 'admincp', 'admin_area',
            'panel', 'cpanel', 'webadmin', 'admin/login', 'admin/index',
            'phpmyadmin', 'pma', 'mysql', 'myadmin', 'phpMyAdmin',
            'backup', 'backups', 'bak', 'old', 'temp', 'tmp', 'test',
            'dev', 'development', 'staging', 'stage', 'beta', 'alpha',
            'api', 'api/v1', 'api/v2', 'rest', 'graphql', 'swagger',
            'docs', 'documentation', 'doc', 'help', 'support',
            'upload', 'uploads', 'files', 'images', 'img', 'media', 'assets',
            'static', 'js', 'css', 'scripts', 'includes', 'inc',
            'config', 'conf', 'configuration', 'settings', 'setup',
            'install', 'installation', 'installer', 'setup.php',
            'cgi-bin', 'cgi', 'bin', 'scripts',
            'data', 'database', 'db', 'sql', 'dump', 'export',
            'log', 'logs', 'debug', 'error', 'errors',
            'user', 'users', 'member', 'members', 'account', 'accounts',
            'profile', 'profiles', 'register', 'signup', 'signin',
            'password', 'forgot', 'reset', 'recover',
            'dashboard', 'portal', 'console', 'manager', 'manage',
            'server-status', 'server-info', 'status', 'info', 'phpinfo',
            '.git', '.svn', '.hg', '.env', '.htaccess', '.htpasswd',
            'web.config', 'crossdomain.xml', 'clientaccesspolicy.xml',
            'sitemap.xml', 'sitemap', 'robots.txt', 'humans.txt',
            'security.txt', '.well-known', '.well-known/security.txt',
            'readme', 'README', 'readme.txt', 'README.md', 'CHANGELOG',
            'license', 'LICENSE', 'version', 'VERSION',
            'wp-content', 'wp-includes', 'wp-json',
            'vendor', 'node_modules', 'bower_components',
            'public', 'private', 'internal', 'external',
            'xmlrpc.php', 'xmlrpc', 'soap', 'wsdl',
            'shell', 'cmd', 'command', 'exec', 'terminal',
            'webshell', 'backdoor', 'c99', 'r57'
        ]

        # Common file extensions
        self.extensions = ['', '.php', '.html', '.htm', '.asp', '.aspx', '.jsp',
                          '.txt', '.xml', '.json', '.bak', '.old', '.orig',
                          '.sql', '.zip', '.tar.gz', '.log', '.conf', '.config']

        # Common ports for web services
        self.common_ports = {
            21: 'FTP',
            22: 'SSH',
            23: 'Telnet',
            25: 'SMTP',
            53: 'DNS',
            80: 'HTTP',
            110: 'POP3',
            111: 'RPC',
            135: 'MSRPC',
            139: 'NetBIOS',
            143: 'IMAP',
            443: 'HTTPS',
            445: 'SMB',
            993: 'IMAPS',
            995: 'POP3S',
            1433: 'MSSQL',
            1521: 'Oracle',
            2049: 'NFS',
            3306: 'MySQL',
            3389: 'RDP',
            5432: 'PostgreSQL',
            5900: 'VNC',
            5985: 'WinRM',
            6379: 'Redis',
            8080: 'HTTP-Alt',
            8443: 'HTTPS-Alt',
            8888: 'HTTP-Alt',
            9000: 'PHP-FPM',
            9200: 'Elasticsearch',
            27017: 'MongoDB'
        }

        # Security headers to check
        self.security_headers = {
            'Strict-Transport-Security': {
                'desc': 'HSTS - Enforces HTTPS connections',
                'recommended': True
            },
            'X-Content-Type-Options': {
                'desc': 'Prevents MIME type sniffing',
                'recommended': True,
                'expected': 'nosniff'
            },
            'X-Frame-Options': {
                'desc': 'Clickjacking protection',
                'recommended': True,
                'expected': ['DENY', 'SAMEORIGIN']
            },
            'X-XSS-Protection': {
                'desc': 'XSS filtering (legacy)',
                'recommended': False
            },
            'Content-Security-Policy': {
                'desc': 'Controls resource loading',
                'recommended': True
            },
            'Referrer-Policy': {
                'desc': 'Controls referrer information',
                'recommended': True
            },
            'Permissions-Policy': {
                'desc': 'Controls browser features',
                'recommended': True
            },
            'X-Powered-By': {
                'desc': 'Technology disclosure (should be removed)',
                'recommended': False,
                'remove': True
            },
            'Server': {
                'desc': 'Server version disclosure',
                'recommended': False,
                'info_leak': True
            }
        }

    def enumerate(self, target: str, options: Dict[str, bool], threads: int,
                  log_callback: Callable[[str, str], None]) -> Dict:
        """
        Run enumeration on target.

        Args:
            target: Target URL or IP
            options: Dictionary of enumeration options
            threads: Number of threads to use
            log_callback: Function to log messages (msg, tag)

        Returns:
            Dictionary of findings
        """
        self.stop_flag = False
        results = {
            'directories': [],
            'files': [],
            'ports': [],
            'headers': {},
            'robots': [],
            'sitemap': [],
            'subdomains': []
        }

        # Parse target
        if not target.startswith('http'):
            target = 'https://' + target

        parsed = urlparse(target)
        base_url = f"{parsed.scheme}://{parsed.netloc}"
        hostname = parsed.netloc.split(':')[0]

        log_callback(f"[*] Target: {base_url}", 'info')
        log_callback(f"[*] Hostname: {hostname}", 'info')
        log_callback(f"[*] Threads: {threads}", 'info')

        # HTTP Header Analysis
        if options.get('headers'):
            log_callback("\n" + "="*50, 'header')
            log_callback("[*] HTTP Header Analysis", 'header')
            log_callback("="*50, 'header')
            results['headers'] = self._analyze_headers(base_url, log_callback)

        # Robots.txt and Sitemap
        if options.get('robots'):
            log_callback("\n" + "="*50, 'header')
            log_callback("[*] Robots.txt / Sitemap Analysis", 'header')
            log_callback("="*50, 'header')
            robots_results = self._check_robots_sitemap(base_url, log_callback)
            results['robots'] = robots_results.get('robots', [])
            results['sitemap'] = robots_results.get('sitemap', [])

        # Port Scanning
        if options.get('ports'):
            log_callback("\n" + "="*50, 'header')
            log_callback("[*] Port Scanning", 'header')
            log_callback("="*50, 'header')
            results['ports'] = self._scan_ports(hostname, threads, log_callback)

        # Directory Enumeration
        if options.get('dirs'):
            log_callback("\n" + "="*50, 'header')
            log_callback("[*] Directory Enumeration", 'header')
            log_callback("="*50, 'header')
            dir_results = self._enumerate_directories(base_url, threads, log_callback)
            results['directories'] = dir_results

        # Subdomain Enumeration
        if options.get('subdomains'):
            log_callback("\n" + "="*50, 'header')
            log_callback("[*] Subdomain Enumeration", 'header')
            log_callback("="*50, 'header')
            results['subdomains'] = self._enumerate_subdomains(hostname, threads, log_callback)

        # Summary
        self._generate_summary(results, log_callback)

        return results

    def stop(self):
        """Stop ongoing enumeration."""
        self.stop_flag = True

    def _analyze_headers(self, url: str, log_callback: Callable) -> Dict:
        """Analyze HTTP security headers."""
        results = {
            'headers': {},
            'missing_security': [],
            'info_leaks': []
        }

        try:
            response = self.session.get(url, timeout=self.timeout)
            headers = dict(response.headers)
            results['headers'] = headers

            log_callback(f"\n[+] Response Headers:", 'info')
            for name, value in headers.items():
                log_callback(f"    {name}: {value[:80]}{'...' if len(value) > 80 else ''}", 'info')

            log_callback(f"\n[*] Security Header Analysis:", 'header')

            for header, info in self.security_headers.items():
                header_value = headers.get(header)

                if info.get('recommended') and not header_value:
                    log_callback(f"[-] Missing: {header} ({info['desc']})", 'warning')
                    results['missing_security'].append(header)

                elif info.get('remove') and header_value:
                    log_callback(f"[!] Remove: {header}: {header_value} (information disclosure)", 'warning')
                    results['info_leaks'].append((header, header_value))

                elif info.get('info_leak') and header_value:
                    log_callback(f"[!] Info Leak: {header}: {header_value}", 'warning')
                    results['info_leaks'].append((header, header_value))

                elif header_value:
                    if info.get('expected'):
                        expected = info['expected']
                        if isinstance(expected, list):
                            if header_value in expected:
                                log_callback(f"[+] {header}: {header_value}", 'success')
                            else:
                                log_callback(f"[~] {header}: {header_value} (check configuration)", 'info')
                        elif header_value == expected:
                            log_callback(f"[+] {header}: {header_value}", 'success')
                        else:
                            log_callback(f"[~] {header}: {header_value} (expected: {expected})", 'info')
                    else:
                        log_callback(f"[+] {header}: Present", 'success')

            # Check for interesting cookies
            log_callback(f"\n[*] Cookie Analysis:", 'header')
            for cookie in response.cookies:
                flags = []
                if cookie.secure:
                    flags.append('Secure')
                else:
                    flags.append('NO Secure flag!')
                if cookie.has_nonstandard_attr('httponly') or 'httponly' in str(cookie).lower():
                    flags.append('HttpOnly')
                else:
                    flags.append('NO HttpOnly flag!')
                if cookie.has_nonstandard_attr('samesite'):
                    flags.append(f"SameSite")

                flag_str = ', '.join(flags)
                tag = 'success' if 'NO' not in flag_str else 'warning'
                log_callback(f"    {cookie.name}: [{flag_str}]", tag)

        except Exception as e:
            log_callback(f"[!] Error analyzing headers: {str(e)}", 'error')

        return results

    def _check_robots_sitemap(self, base_url: str, log_callback: Callable) -> Dict:
        """Check robots.txt and sitemap.xml."""
        results = {'robots': [], 'sitemap': []}

        # Check robots.txt
        robots_url = urljoin(base_url, '/robots.txt')
        log_callback(f"\n[*] Checking {robots_url}", 'info')

        try:
            response = self.session.get(robots_url, timeout=self.timeout)
            if response.status_code == 200:
                log_callback(f"[+] robots.txt found!", 'success')

                lines = response.text.split('\n')
                interesting = []

                for line in lines:
                    line = line.strip()
                    if line and not line.startswith('#'):
                        log_callback(f"    {line}", 'info')

                        # Extract disallowed paths
                        if 'disallow:' in line.lower():
                            path = line.split(':', 1)[1].strip()
                            if path and path != '/':
                                interesting.append(path)
                                results['robots'].append({'type': 'disallow', 'path': path})

                        # Check for sitemap references
                        if 'sitemap:' in line.lower():
                            sitemap_url = line.split(':', 1)[1].strip()
                            if sitemap_url.startswith('http'):
                                results['sitemap'].append(sitemap_url)

                if interesting:
                    log_callback(f"\n[+] Interesting disallowed paths:", 'warning')
                    for path in interesting[:10]:
                        log_callback(f"    - {path}", 'warning')
            else:
                log_callback(f"[-] robots.txt not found (Status: {response.status_code})", 'info')

        except Exception as e:
            log_callback(f"[!] Error checking robots.txt: {str(e)}", 'error')

        # Check sitemap.xml
        sitemap_urls = [
            urljoin(base_url, '/sitemap.xml'),
            urljoin(base_url, '/sitemap_index.xml'),
            urljoin(base_url, '/sitemap/')
        ]

        for sitemap_url in sitemap_urls:
            if self.stop_flag:
                break

            try:
                response = self.session.get(sitemap_url, timeout=self.timeout)
                if response.status_code == 200 and 'xml' in response.headers.get('Content-Type', '').lower():
                    log_callback(f"\n[+] Sitemap found: {sitemap_url}", 'success')

                    # Extract URLs from sitemap
                    urls = re.findall(r'<loc>([^<]+)</loc>', response.text)
                    log_callback(f"    Found {len(urls)} URLs in sitemap", 'info')

                    for url in urls[:5]:
                        log_callback(f"    - {url}", 'info')

                    if len(urls) > 5:
                        log_callback(f"    ... and {len(urls) - 5} more", 'info')

                    results['sitemap'].extend(urls)
                    break

            except Exception:
                continue

        return results

    def _scan_ports(self, hostname: str, threads: int, log_callback: Callable) -> List[Dict]:
        """Scan common ports."""
        results = []
        open_ports = []

        log_callback(f"\n[*] Scanning {len(self.common_ports)} common ports on {hostname}", 'info')

        def scan_port(port: int) -> Optional[Dict]:
            if self.stop_flag:
                return None

            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(2)
                result = sock.connect_ex((hostname, port))
                sock.close()

                if result == 0:
                    service = self.common_ports.get(port, 'Unknown')
                    return {'port': port, 'service': service, 'state': 'open'}
            except Exception:
                pass
            return None

        with ThreadPoolExecutor(max_workers=threads) as executor:
            futures = {executor.submit(scan_port, port): port
                      for port in self.common_ports.keys()}

            for future in as_completed(futures):
                if self.stop_flag:
                    break

                result = future.result()
                if result:
                    results.append(result)
                    log_callback(f"[+] Port {result['port']}/tcp OPEN - {result['service']}", 'success')

        if not results:
            log_callback("[-] No open ports found in common port list", 'info')
        else:
            log_callback(f"\n[+] Found {len(results)} open ports", 'success')

        return results

    def _enumerate_directories(self, base_url: str, threads: int,
                               log_callback: Callable) -> List[Dict]:
        """Enumerate directories and files."""
        results = []
        found_count = [0]

        total = len(self.common_dirs)
        log_callback(f"\n[*] Testing {total} common paths...", 'info')

        def check_path(path: str) -> Optional[Dict]:
            if self.stop_flag:
                return None

            url = urljoin(base_url + '/', path)

            try:
                response = self.session.get(url, timeout=self.timeout, allow_redirects=False)

                # Consider 200, 301, 302, 403 as potentially interesting
                if response.status_code in [200, 301, 302, 403]:
                    with self._lock:
                        found_count[0] += 1

                    result = {
                        'path': '/' + path,
                        'url': url,
                        'status': response.status_code,
                        'size': len(response.content)
                    }

                    # Add redirect location if applicable
                    if response.status_code in [301, 302]:
                        result['redirect'] = response.headers.get('Location', '')

                    return result

            except Exception:
                pass

            return None

        with ThreadPoolExecutor(max_workers=threads) as executor:
            futures = {executor.submit(check_path, path): path
                      for path in self.common_dirs}

            for future in as_completed(futures):
                if self.stop_flag:
                    break

                result = future.result()
                if result:
                    results.append(result)

                    status = result['status']
                    path = result['path']
                    size = result['size']

                    if status == 200:
                        log_callback(f"[+] {status} - {path} ({size} bytes)", 'success')
                    elif status == 403:
                        log_callback(f"[!] {status} - {path} (Forbidden - exists but restricted)", 'warning')
                    elif status in [301, 302]:
                        redirect = result.get('redirect', '')
                        log_callback(f"[~] {status} - {path} -> {redirect}", 'info')

        log_callback(f"\n[+] Directory enumeration complete. Found {len(results)} paths.", 'success')

        return results

    def _enumerate_subdomains(self, hostname: str, threads: int,
                              log_callback: Callable) -> List[Dict]:
        """Enumerate subdomains."""
        results = []

        # Extract base domain
        parts = hostname.split('.')
        if len(parts) < 2:
            log_callback("[!] Cannot enumerate subdomains for this hostname", 'warning')
            return results

        base_domain = '.'.join(parts[-2:]) if len(parts) >= 2 else hostname

        common_subdomains = [
            'www', 'mail', 'remote', 'blog', 'webmail', 'server', 'ns1', 'ns2',
            'smtp', 'secure', 'vpn', 'admin', 'portal', 'api', 'dev', 'staging',
            'test', 'app', 'mobile', 'cloud', 'ftp', 'cdn', 'static', 'assets',
            'media', 'img', 'images', 'download', 'store', 'shop', 'support',
            'help', 'docs', 'wiki', 'forum', 'git', 'gitlab', 'jenkins',
            'ci', 'status', 'monitor', 'analytics', 'beta', 'alpha', 'demo',
            'sandbox', 'internal', 'intranet', 'corp', 'corporate', 'hr',
            'crm', 'erp', 'billing', 'payment', 'checkout', 'cart'
        ]

        log_callback(f"\n[*] Enumerating subdomains for {base_domain}", 'info')
        log_callback(f"[*] Testing {len(common_subdomains)} common subdomains...", 'info')

        def check_subdomain(sub: str) -> Optional[Dict]:
            if self.stop_flag:
                return None

            full_hostname = f"{sub}.{base_domain}"

            try:
                # DNS resolution
                ip = socket.gethostbyname(full_hostname)

                result = {
                    'subdomain': full_hostname,
                    'ip': ip
                }

                # Try HTTP connection
                for scheme in ['https', 'http']:
                    try:
                        url = f"{scheme}://{full_hostname}"
                        response = self.session.get(url, timeout=3, allow_redirects=False)
                        result['http_status'] = response.status_code
                        result['url'] = url
                        break
                    except:
                        continue

                return result

            except socket.gaierror:
                return None
            except Exception:
                return None

        with ThreadPoolExecutor(max_workers=threads) as executor:
            futures = {executor.submit(check_subdomain, sub): sub
                      for sub in common_subdomains}

            for future in as_completed(futures):
                if self.stop_flag:
                    break

                result = future.result()
                if result:
                    results.append(result)
                    status = result.get('http_status', 'N/A')
                    log_callback(f"[+] {result['subdomain']} -> {result['ip']} (HTTP: {status})", 'success')

        log_callback(f"\n[+] Found {len(results)} subdomains", 'success')

        return results

    def _generate_summary(self, results: Dict, log_callback: Callable):
        """Generate enumeration summary."""
        log_callback(f"\n{'='*60}", 'header')
        log_callback("[*] ENUMERATION SUMMARY", 'header')
        log_callback(f"{'='*60}", 'header')

        # Directories
        dirs = results.get('directories', [])
        if dirs:
            log_callback(f"\n[+] Found {len(dirs)} accessible paths:", 'success')
            accessible = [d for d in dirs if d['status'] == 200]
            forbidden = [d for d in dirs if d['status'] == 403]
            redirects = [d for d in dirs if d['status'] in [301, 302]]

            if accessible:
                log_callback(f"    - {len(accessible)} accessible (200)", 'info')
            if forbidden:
                log_callback(f"    - {len(forbidden)} forbidden (403)", 'info')
            if redirects:
                log_callback(f"    - {len(redirects)} redirects (301/302)", 'info')

        # Ports
        ports = results.get('ports', [])
        if ports:
            log_callback(f"\n[+] Open ports: {', '.join([str(p['port']) for p in ports])}", 'success')

        # Security headers
        headers = results.get('headers', {})
        missing = headers.get('missing_security', [])
        leaks = headers.get('info_leaks', [])

        if missing:
            log_callback(f"\n[!] Missing {len(missing)} security headers", 'warning')
        if leaks:
            log_callback(f"[!] Found {len(leaks)} information disclosure headers", 'warning')

        # Subdomains
        subs = results.get('subdomains', [])
        if subs:
            log_callback(f"\n[+] Found {len(subs)} subdomains", 'success')

        # Recommendations
        log_callback("\n[*] RECOMMENDED NEXT STEPS:", 'header')

        if any(d['path'] in ['/admin', '/administrator', '/wp-admin', '/phpmyadmin']
               for d in dirs if d.get('status') in [200, 403]):
            log_callback("    - Test admin panels for default credentials", 'info')
            log_callback("    - Check for authentication bypass", 'info')

        if any(d['path'] in ['/.git', '/.svn', '/.env', '/backup'] for d in dirs):
            log_callback("    - Check for sensitive file disclosure", 'warning')
            log_callback("    - Try git-dumper if .git is accessible", 'warning')

        if any(p['port'] in [21, 22, 23, 3389] for p in ports):
            log_callback("    - Test remote access services for weak credentials", 'info')

        if any(p['port'] in [3306, 5432, 1433, 27017, 6379] for p in ports):
            log_callback("    - Check for exposed databases", 'warning')
            log_callback("    - Test for unauthenticated access", 'warning')

        log_callback("\n    - Run targeted scans on discovered paths", 'info')
        log_callback("    - Test forms for SQL injection", 'info')
        log_callback("    - Check for version-specific vulnerabilities", 'info')
