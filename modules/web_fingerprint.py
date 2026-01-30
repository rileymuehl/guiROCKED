"""
Web Fingerprinting Module for ROCKED
Identifies web technologies, CMS, frameworks, servers, and more.
"""

import requests
import re
from typing import Dict, Callable, List, Optional
from urllib.parse import urlparse, urljoin
import hashlib


class WebFingerprinter:
    """Fingerprints web applications to identify technologies."""

    def __init__(self):
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        })
        self.timeout = 10

        # CMS signatures
        self.cms_signatures = {
            'WordPress': {
                'paths': ['/wp-admin/', '/wp-content/', '/wp-includes/', '/wp-login.php'],
                'headers': {},
                'html': [
                    r'/wp-content/',
                    r'/wp-includes/',
                    r'<meta name="generator" content="WordPress',
                    r'wp-json',
                    r'/xmlrpc\.php'
                ],
                'cookies': ['wordpress_', 'wp-settings-']
            },
            'Drupal': {
                'paths': ['/core/misc/drupal.js', '/sites/default/', '/misc/drupal.js'],
                'headers': {'X-Generator': 'Drupal', 'X-Drupal-Cache': ''},
                'html': [
                    r'Drupal\.settings',
                    r'/sites/default/files/',
                    r'<meta name="Generator" content="Drupal'
                ],
                'cookies': ['SSESS', 'Drupal.visitor']
            },
            'Joomla': {
                'paths': ['/administrator/', '/components/', '/modules/', '/templates/'],
                'headers': {},
                'html': [
                    r'/media/jui/',
                    r'<meta name="generator" content="Joomla',
                    r'/components/com_'
                ],
                'cookies': []
            },
            'Magento': {
                'paths': ['/skin/frontend/', '/js/mage/', '/app/etc/local.xml'],
                'headers': {},
                'html': [
                    r'Mage\.Cookies',
                    r'/skin/frontend/',
                    r'MAGENTO_',
                    r'var BLANK_URL'
                ],
                'cookies': ['frontend', 'adminhtml']
            },
            'Shopify': {
                'paths': [],
                'headers': {'X-ShopId': '', 'X-Shopify-Stage': ''},
                'html': [
                    r'cdn\.shopify\.com',
                    r'Shopify\.theme',
                    r'myshopify\.com'
                ],
                'cookies': ['_shopify']
            },
            'Laravel': {
                'paths': [],
                'headers': {},
                'html': [
                    r'laravel_session',
                    r'csrf-token'
                ],
                'cookies': ['laravel_session', 'XSRF-TOKEN']
            },
            'Django': {
                'paths': ['/admin/'],
                'headers': {},
                'html': [
                    r'csrfmiddlewaretoken',
                    r'__admin_media_prefix__'
                ],
                'cookies': ['csrftoken', 'sessionid']
            },
            'ASP.NET': {
                'paths': [],
                'headers': {'X-AspNet-Version': '', 'X-Powered-By': 'ASP.NET'},
                'html': [
                    r'__VIEWSTATE',
                    r'__EVENTVALIDATION',
                    r'asp\.net'
                ],
                'cookies': ['ASP.NET_SessionId', '.ASPXAUTH']
            },
            'Ruby on Rails': {
                'paths': [],
                'headers': {'X-Powered-By': 'Phusion Passenger'},
                'html': [
                    r'csrf-param',
                    r'csrf-token'
                ],
                'cookies': ['_session_id']
            },
            'Flask': {
                'paths': [],
                'headers': {},
                'html': [],
                'cookies': ['session']  # Flask's default session cookie
            },
            'Express': {
                'paths': [],
                'headers': {'X-Powered-By': 'Express'},
                'html': [],
                'cookies': ['connect.sid']
            }
        }

        # Server signatures
        self.server_signatures = {
            'Apache': {
                'headers': {'Server': r'Apache/?[\d.]*'},
                'html': [r'Apache Server', r'apache2']
            },
            'Nginx': {
                'headers': {'Server': r'nginx/?[\d.]*'},
                'html': []
            },
            'IIS': {
                'headers': {'Server': r'Microsoft-IIS/?[\d.]*'},
                'html': []
            },
            'LiteSpeed': {
                'headers': {'Server': r'LiteSpeed'},
                'html': []
            },
            'Cloudflare': {
                'headers': {'Server': r'cloudflare', 'CF-RAY': ''},
                'html': []
            },
            'Tomcat': {
                'headers': {'Server': r'Apache-Coyote'},
                'html': [r'Apache Tomcat']
            },
            'Gunicorn': {
                'headers': {'Server': r'gunicorn'},
                'html': []
            },
            'Node.js': {
                'headers': {'X-Powered-By': r'Express'},
                'html': []
            }
        }

        # WAF signatures
        self.waf_signatures = {
            'Cloudflare': {
                'headers': {'CF-RAY': '', 'Server': r'cloudflare'},
                'cookies': ['__cfduid', 'cf_clearance']
            },
            'AWS WAF': {
                'headers': {'x-amzn-RequestId': '', 'x-amz-apigw-id': ''},
                'cookies': ['awsalb', 'awsalbcors']
            },
            'Akamai': {
                'headers': {'X-Akamai-Transformed': ''},
                'cookies': ['akamai']
            },
            'Imperva/Incapsula': {
                'headers': {'X-CDN': 'Incapsula'},
                'cookies': ['incap_ses', 'visid_incap']
            },
            'Sucuri': {
                'headers': {'X-Sucuri-ID': '', 'Server': r'Sucuri'},
                'cookies': []
            },
            'ModSecurity': {
                'headers': {'Server': r'ModSecurity'},
                'html': [r'ModSecurity', r'Mod_Security']
            },
            'F5 BIG-IP': {
                'headers': {},
                'cookies': ['BIGipServer', 'TS']
            },
            'Barracuda': {
                'headers': {},
                'cookies': ['barra_counter_session']
            },
            'FortiWeb': {
                'headers': {},
                'cookies': ['FORTIWAFSID']
            }
        }

        # JavaScript library signatures
        self.js_signatures = {
            'jQuery': [r'jquery[.-]?(\d+\.?\d*\.?\d*)?(?:\.min)?\.js', r'\$\(document\)\.ready'],
            'React': [r'react[.-]?(\d+\.?\d*\.?\d*)?(?:\.min)?\.js', r'ReactDOM', r'_reactRootContainer'],
            'Angular': [r'angular[.-]?(\d+\.?\d*\.?\d*)?(?:\.min)?\.js', r'ng-app', r'ng-controller'],
            'Vue.js': [r'vue[.-]?(\d+\.?\d*\.?\d*)?(?:\.min)?\.js', r'v-bind', r'v-model', r'__vue__'],
            'Bootstrap': [r'bootstrap[.-]?(\d+\.?\d*\.?\d*)?(?:\.min)?\.js', r'bootstrap\.min\.css'],
            'Lodash': [r'lodash[.-]?(\d+\.?\d*\.?\d*)?(?:\.min)?\.js'],
            'Moment.js': [r'moment[.-]?(\d+\.?\d*\.?\d*)?(?:\.min)?\.js'],
            'Axios': [r'axios[.-]?(\d+\.?\d*\.?\d*)?(?:\.min)?\.js'],
            'D3.js': [r'd3[.-]?(\d+\.?\d*\.?\d*)?(?:\.min)?\.js'],
            'Chart.js': [r'chart[.-]?(\d+\.?\d*\.?\d*)?(?:\.min)?\.js'],
            'Three.js': [r'three[.-]?(\d+\.?\d*\.?\d*)?(?:\.min)?\.js'],
            'Socket.io': [r'socket\.io[.-]?(\d+\.?\d*\.?\d*)?(?:\.min)?\.js']
        }

    def fingerprint(self, url: str, options: Dict[str, bool],
                    log_callback: Callable[[str, str], None]) -> Dict:
        """
        Fingerprint the target web application.

        Args:
            url: Target URL
            options: Dictionary of what to detect
            log_callback: Function to log messages (msg, tag)

        Returns:
            Dictionary of findings
        """
        results = {
            'cms': None,
            'server': None,
            'framework': None,
            'waf': None,
            'os': None,
            'technologies': [],
            'js_libraries': [],
            'headers': {},
            'cookies': [],
            'meta': {}
        }

        # Normalize URL
        if not url.startswith('http'):
            url = 'https://' + url

        log_callback(f"[*] Target: {url}", 'info')

        # Fetch the main page
        log_callback("[*] Fetching main page...", 'info')
        try:
            response = self.session.get(url, timeout=self.timeout, allow_redirects=True)
            results['headers'] = dict(response.headers)
            results['cookies'] = [c.name for c in response.cookies]
            log_callback(f"[+] Status: {response.status_code}", 'success')
            log_callback(f"[+] Final URL: {response.url}", 'info')
        except Exception as e:
            log_callback(f"[!] Failed to fetch URL: {str(e)}", 'error')
            return results

        html_content = response.text

        # Detect server software
        if options.get('server'):
            log_callback("\n[*] Detecting server software...", 'info')
            server_info = self._detect_server(response.headers, html_content)
            if server_info:
                results['server'] = server_info
                log_callback(f"[+] Server: {server_info['name']}", 'success')
                if server_info.get('version'):
                    log_callback(f"    Version: {server_info['version']}", 'info')
            else:
                log_callback("[-] Server not identified from headers", 'warning')

        # Detect CMS
        if options.get('cms'):
            log_callback("\n[*] Detecting CMS...", 'info')
            cms_info = self._detect_cms(url, response.headers, html_content, response.cookies)
            if cms_info:
                results['cms'] = cms_info
                log_callback(f"[+] CMS Detected: {cms_info['name']}", 'success')
                if cms_info.get('version'):
                    log_callback(f"    Version: {cms_info['version']}", 'info')
                if cms_info.get('confidence'):
                    log_callback(f"    Confidence: {cms_info['confidence']}", 'info')
            else:
                log_callback("[-] No common CMS detected", 'info')

        # Detect framework
        if options.get('framework'):
            log_callback("\n[*] Detecting web framework...", 'info')
            framework_info = self._detect_framework(response.headers, html_content, response.cookies)
            if framework_info:
                results['framework'] = framework_info
                log_callback(f"[+] Framework: {framework_info['name']}", 'success')
            else:
                log_callback("[-] Framework not clearly identified", 'info')

        # Detect WAF
        if options.get('waf'):
            log_callback("\n[*] Detecting WAF/CDN...", 'info')
            waf_info = self._detect_waf(response.headers, response.cookies)
            if waf_info:
                results['waf'] = waf_info
                log_callback(f"[+] WAF/CDN Detected: {waf_info['name']}", 'warning')
                log_callback(f"    Note: This may affect scanning/exploitation", 'info')
            else:
                log_callback("[-] No common WAF detected", 'success')

        # Detect OS
        if options.get('os'):
            log_callback("\n[*] Attempting OS detection...", 'info')
            os_info = self._detect_os(response.headers, html_content, url)
            if os_info:
                results['os'] = os_info
                log_callback(f"[+] Likely OS: {os_info}", 'success')
            else:
                log_callback("[-] OS could not be determined", 'info')

        # Detect JavaScript libraries
        if options.get('js'):
            log_callback("\n[*] Detecting JavaScript libraries...", 'info')
            js_libs = self._detect_js_libraries(html_content)
            results['js_libraries'] = js_libs
            if js_libs:
                for lib in js_libs:
                    version = f" ({lib['version']})" if lib.get('version') else ""
                    log_callback(f"[+] {lib['name']}{version}", 'info')
            else:
                log_callback("[-] No common JS libraries detected", 'info')

        # Extract meta information
        log_callback("\n[*] Extracting meta information...", 'info')
        meta_info = self._extract_meta(html_content)
        results['meta'] = meta_info
        if meta_info.get('generator'):
            log_callback(f"[+] Generator: {meta_info['generator']}", 'info')
        if meta_info.get('author'):
            log_callback(f"[+] Author: {meta_info['author']}", 'info')
        if meta_info.get('powered_by'):
            log_callback(f"[+] Powered By: {meta_info['powered_by']}", 'info')

        # Summary and recommendations
        log_callback(f"\n{'='*60}", 'header')
        log_callback("[*] FINGERPRINT SUMMARY", 'header')
        log_callback(f"{'='*60}", 'header')

        self._generate_summary(results, log_callback)

        return results

    def _detect_server(self, headers: Dict, html: str) -> Optional[Dict]:
        """Detect web server from headers."""
        server_header = headers.get('Server', '')

        for server_name, sigs in self.server_signatures.items():
            # Check headers
            for header_name, pattern in sigs['headers'].items():
                header_value = headers.get(header_name, '')
                if pattern:
                    if re.search(pattern, header_value, re.IGNORECASE):
                        version = self._extract_version(header_value)
                        return {'name': server_name, 'version': version}
                elif header_value:  # Header exists
                    return {'name': server_name, 'version': None}

            # Check HTML
            for pattern in sigs.get('html', []):
                if re.search(pattern, html, re.IGNORECASE):
                    return {'name': server_name, 'version': None}

        # Try to extract from raw server header
        if server_header:
            version = self._extract_version(server_header)
            return {'name': server_header.split('/')[0], 'version': version}

        return None

    def _detect_cms(self, url: str, headers: Dict, html: str, cookies) -> Optional[Dict]:
        """Detect Content Management System."""
        for cms_name, sigs in self.cms_signatures.items():
            confidence = 0
            evidence = []

            # Check HTML patterns
            for pattern in sigs['html']:
                if re.search(pattern, html, re.IGNORECASE):
                    confidence += 30
                    evidence.append(f"HTML pattern: {pattern[:30]}...")

            # Check cookies
            cookie_names = [c.name for c in cookies]
            for cookie_pattern in sigs['cookies']:
                for cookie in cookie_names:
                    if cookie_pattern.lower() in cookie.lower():
                        confidence += 20
                        evidence.append(f"Cookie: {cookie}")

            # Check headers
            for header_name, header_pattern in sigs['headers'].items():
                header_value = headers.get(header_name, '')
                if header_pattern:
                    if re.search(header_pattern, header_value, re.IGNORECASE):
                        confidence += 25
                        evidence.append(f"Header: {header_name}")
                elif header_value:
                    confidence += 25
                    evidence.append(f"Header: {header_name}")

            # Check paths
            for path in sigs['paths'][:3]:  # Limit path checks
                try:
                    check_url = urljoin(url, path)
                    resp = self.session.head(check_url, timeout=5)
                    if resp.status_code in [200, 301, 302, 403]:
                        confidence += 15
                        evidence.append(f"Path exists: {path}")
                except:
                    pass

            if confidence >= 30:
                # Try to detect version
                version = self._detect_cms_version(cms_name, html, url)
                return {
                    'name': cms_name,
                    'version': version,
                    'confidence': f"{min(confidence, 100)}%",
                    'evidence': evidence
                }

        return None

    def _detect_cms_version(self, cms_name: str, html: str, url: str) -> Optional[str]:
        """Attempt to detect CMS version."""
        version_patterns = {
            'WordPress': [
                r'<meta name="generator" content="WordPress ([\d.]+)"',
                r'/wp-includes/.*\?ver=([\d.]+)',
                r'/wp-content/.*\?ver=([\d.]+)'
            ],
            'Drupal': [
                r'<meta name="generator" content="Drupal ([\d.]+)"',
                r'Drupal ([\d.]+)'
            ],
            'Joomla': [
                r'<meta name="generator" content="Joomla! - Open Source Content Management - Version ([\d.]+)"',
                r'Joomla! ([\d.]+)'
            ]
        }

        patterns = version_patterns.get(cms_name, [])
        for pattern in patterns:
            match = re.search(pattern, html, re.IGNORECASE)
            if match:
                return match.group(1)

        return None

    def _detect_framework(self, headers: Dict, html: str, cookies) -> Optional[Dict]:
        """Detect web framework."""
        frameworks = []

        # Check for ASP.NET
        if headers.get('X-AspNet-Version') or headers.get('X-Powered-By', '').lower() == 'asp.net':
            version = headers.get('X-AspNet-Version')
            return {'name': 'ASP.NET', 'version': version}

        # Check for PHP
        php_version = headers.get('X-Powered-By', '')
        if 'PHP' in php_version:
            version = self._extract_version(php_version)
            return {'name': 'PHP', 'version': version}

        # Check HTML patterns for frameworks
        cookie_names = [c.name for c in cookies]

        for cms_name, sigs in self.cms_signatures.items():
            if cms_name in ['Laravel', 'Django', 'Ruby on Rails', 'Flask', 'Express']:
                for cookie_pattern in sigs['cookies']:
                    if any(cookie_pattern.lower() in c.lower() for c in cookie_names):
                        return {'name': cms_name, 'version': None}

                for pattern in sigs['html']:
                    if re.search(pattern, html, re.IGNORECASE):
                        return {'name': cms_name, 'version': None}

        return None

    def _detect_waf(self, headers: Dict, cookies) -> Optional[Dict]:
        """Detect Web Application Firewall."""
        cookie_names = [c.name for c in cookies]

        for waf_name, sigs in self.waf_signatures.items():
            # Check headers
            for header_name, pattern in sigs['headers'].items():
                header_value = headers.get(header_name, '')
                if pattern:
                    if re.search(pattern, header_value, re.IGNORECASE):
                        return {'name': waf_name}
                elif header_value:
                    return {'name': waf_name}

            # Check cookies
            for cookie_pattern in sigs.get('cookies', []):
                for cookie in cookie_names:
                    if cookie_pattern.lower() in cookie.lower():
                        return {'name': waf_name}

        return None

    def _detect_os(self, headers: Dict, html: str, url: str) -> Optional[str]:
        """Attempt OS detection based on various indicators."""
        indicators = {
            'Windows': 0,
            'Linux': 0
        }

        # Check server header
        server = headers.get('Server', '').lower()
        if 'win' in server or 'iis' in server:
            indicators['Windows'] += 30
        if 'unix' in server or 'ubuntu' in server or 'debian' in server or 'centos' in server:
            indicators['Linux'] += 30

        # Check X-Powered-By
        powered_by = headers.get('X-Powered-By', '').lower()
        if 'asp.net' in powered_by or 'win' in powered_by:
            indicators['Windows'] += 20
        if 'php' in powered_by:
            indicators['Linux'] += 5  # PHP is more common on Linux but not exclusive

        # Check for Windows-specific paths in HTML
        if re.search(r'[A-Za-z]:\\', html):  # Windows path pattern
            indicators['Windows'] += 20
        if re.search(r'/var/www|/usr/share|/etc/', html):
            indicators['Linux'] += 20

        # Check response headers case sensitivity (Windows is case-insensitive)
        # This is a heuristic

        if indicators['Windows'] > indicators['Linux'] and indicators['Windows'] >= 20:
            return 'Windows'
        elif indicators['Linux'] > indicators['Windows'] and indicators['Linux'] >= 20:
            return 'Linux/Unix'

        return None

    def _detect_js_libraries(self, html: str) -> List[Dict]:
        """Detect JavaScript libraries from HTML."""
        libraries = []

        for lib_name, patterns in self.js_signatures.items():
            for pattern in patterns:
                match = re.search(pattern, html, re.IGNORECASE)
                if match:
                    version = None
                    # Try to extract version from match groups
                    if match.groups():
                        version = match.group(1) if match.group(1) else None

                    if not any(l['name'] == lib_name for l in libraries):
                        libraries.append({'name': lib_name, 'version': version})
                    break

        return libraries

    def _extract_meta(self, html: str) -> Dict:
        """Extract meta tag information."""
        meta = {}

        # Generator
        gen_match = re.search(r'<meta\s+name=["\']generator["\']\s+content=["\']([^"\']+)["\']',
                             html, re.IGNORECASE)
        if gen_match:
            meta['generator'] = gen_match.group(1)

        # Author
        author_match = re.search(r'<meta\s+name=["\']author["\']\s+content=["\']([^"\']+)["\']',
                                html, re.IGNORECASE)
        if author_match:
            meta['author'] = author_match.group(1)

        # Title
        title_match = re.search(r'<title>([^<]+)</title>', html, re.IGNORECASE)
        if title_match:
            meta['title'] = title_match.group(1).strip()

        # X-Powered-By in HTML comments
        powered_match = re.search(r'powered by\s+([^\s<"\']+)', html, re.IGNORECASE)
        if powered_match:
            meta['powered_by'] = powered_match.group(1)

        return meta

    def _extract_version(self, text: str) -> Optional[str]:
        """Extract version number from text."""
        match = re.search(r'([\d]+\.[\d]+\.?[\d]*\.?[\d]*)', text)
        return match.group(1) if match else None

    def _generate_summary(self, results: Dict, log_callback: Callable):
        """Generate summary and recommendations."""

        log_callback("\n[*] Detected Technologies:", 'info')

        if results['server']:
            srv = results['server']
            ver = f" {srv['version']}" if srv.get('version') else ""
            log_callback(f"    Server: {srv['name']}{ver}", 'info')

        if results['cms']:
            cms = results['cms']
            ver = f" {cms['version']}" if cms.get('version') else ""
            log_callback(f"    CMS: {cms['name']}{ver}", 'info')

        if results['framework']:
            fw = results['framework']
            ver = f" {fw['version']}" if fw.get('version') else ""
            log_callback(f"    Framework: {fw['name']}{ver}", 'info')

        if results['waf']:
            log_callback(f"    WAF/CDN: {results['waf']['name']}", 'warning')

        if results['os']:
            log_callback(f"    OS: {results['os']}", 'info')

        if results['js_libraries']:
            libs = ', '.join([l['name'] for l in results['js_libraries'][:5]])
            log_callback(f"    JS Libraries: {libs}", 'info')

        # Recommendations
        log_callback("\n[*] RECOMMENDATIONS:", 'header')

        if results['cms']:
            cms_name = results['cms']['name']
            version = results['cms'].get('version')
            log_callback(f"\n1. {cms_name} Specific Checks:", 'warning')

            if cms_name == 'WordPress':
                log_callback("   - Check /wp-json/wp/v2/users for user enumeration", 'info')
                log_callback("   - Test /xmlrpc.php for brute force", 'info')
                log_callback("   - Enumerate plugins: /wp-content/plugins/", 'info')
                log_callback("   - Run: wpscan --url <target>", 'info')
            elif cms_name == 'Drupal':
                log_callback("   - Check for Drupalgeddon vulnerabilities", 'info')
                log_callback("   - Enumerate modules in /sites/all/modules/", 'info')
                log_callback("   - Run: droopescan scan drupal -u <target>", 'info')
            elif cms_name == 'Joomla':
                log_callback("   - Check /administrator/ for admin panel", 'info')
                log_callback("   - Run: joomscan -u <target>", 'info')

            if version:
                log_callback(f"\n2. Search for {cms_name} {version} vulnerabilities:", 'warning')
                log_callback(f"   - searchsploit {cms_name.lower()} {version}", 'info')
                log_callback(f"   - Check CVE databases", 'info')

        if results['waf']:
            log_callback("\n3. WAF Bypass Considerations:", 'warning')
            log_callback("   - Use encoding (URL, double URL, Unicode)", 'info')
            log_callback("   - Try case manipulation", 'info')
            log_callback("   - Use HTTP parameter pollution", 'info')
            log_callback("   - Consider timing-based attacks", 'info')

        if results['server']:
            srv_name = results['server']['name']
            srv_ver = results['server'].get('version')
            if srv_ver:
                log_callback(f"\n4. Server Version Check:", 'warning')
                log_callback(f"   - searchsploit {srv_name.lower()} {srv_ver}", 'info')

        log_callback("\n5. General Next Steps:", 'header')
        log_callback("   - Run directory enumeration", 'info')
        log_callback("   - Check for sensitive files (robots.txt, sitemap.xml)", 'info')
        log_callback("   - Test for SQL injection on input fields", 'info')
        log_callback("   - Look for version-specific CVEs", 'info')
