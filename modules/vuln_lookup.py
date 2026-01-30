"""
Vulnerability Lookup Module for ROCKED
Searches for CVEs, exploits, and known vulnerabilities.
"""

import requests
import re
from typing import Dict, Callable, List, Optional
from datetime import datetime
import json


class VulnLookup:
    """Searches for vulnerabilities and exploits."""

    def __init__(self):
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'ROCKED Vulnerability Scanner/1.0'
        })
        self.timeout = 15

        # NVD API endpoint (no key required for basic queries)
        self.nvd_api = "https://services.nvd.nist.gov/rest/json/cves/2.0"

        # Common product to CPE mappings for better searches
        self.product_mappings = {
            'apache': 'cpe:2.3:a:apache:http_server',
            'nginx': 'cpe:2.3:a:nginx:nginx',
            'wordpress': 'cpe:2.3:a:wordpress:wordpress',
            'drupal': 'cpe:2.3:a:drupal:drupal',
            'joomla': 'cpe:2.3:a:joomla:joomla',
            'php': 'cpe:2.3:a:php:php',
            'mysql': 'cpe:2.3:a:mysql:mysql',
            'postgresql': 'cpe:2.3:a:postgresql:postgresql',
            'tomcat': 'cpe:2.3:a:apache:tomcat',
            'iis': 'cpe:2.3:a:microsoft:internet_information_services',
            'openssh': 'cpe:2.3:a:openbsd:openssh',
            'vsftpd': 'cpe:2.3:a:vsftpd_project:vsftpd',
            'proftpd': 'cpe:2.3:a:proftpd:proftpd',
            'jenkins': 'cpe:2.3:a:jenkins:jenkins',
            'gitlab': 'cpe:2.3:a:gitlab:gitlab',
            'elasticsearch': 'cpe:2.3:a:elastic:elasticsearch',
            'redis': 'cpe:2.3:a:redis:redis',
            'mongodb': 'cpe:2.3:a:mongodb:mongodb',
            'docker': 'cpe:2.3:a:docker:docker',
            'kubernetes': 'cpe:2.3:a:kubernetes:kubernetes'
        }

        # Known high-profile vulnerabilities for quick reference
        self.notable_cves = {
            'log4j': ['CVE-2021-44228', 'CVE-2021-45046', 'CVE-2021-45105'],
            'apache': ['CVE-2021-41773', 'CVE-2021-42013', 'CVE-2019-0211'],
            'wordpress': ['CVE-2022-21661', 'CVE-2021-29447', 'CVE-2019-8942'],
            'drupal': ['CVE-2018-7600', 'CVE-2018-7602', 'CVE-2019-6340'],
            'struts': ['CVE-2017-5638', 'CVE-2018-11776'],
            'spring': ['CVE-2022-22965', 'CVE-2022-22963'],
            'openssh': ['CVE-2018-15473', 'CVE-2016-10012'],
            'sudo': ['CVE-2021-3156', 'CVE-2019-14287'],
            'shellshock': ['CVE-2014-6271', 'CVE-2014-7169'],
            'heartbleed': ['CVE-2014-0160'],
            'eternalblue': ['CVE-2017-0144'],
            'bluekeep': ['CVE-2019-0708'],
            'zerologon': ['CVE-2020-1472'],
            'printnightmare': ['CVE-2021-34527', 'CVE-2021-1675'],
            'exchange': ['CVE-2021-26855', 'CVE-2021-27065']  # ProxyLogon
        }

    def search(self, query: str, search_type: str, filters: Dict[str, bool],
               log_callback: Callable[[str, str], None]) -> Dict:
        """
        Search for vulnerabilities.

        Args:
            query: Search query (product name, CVE ID, or keyword)
            search_type: Type of search (product, cve, keyword)
            filters: Dictionary of filters (critical, high, exploit_avail)
            log_callback: Function to log messages (msg, tag)

        Returns:
            Dictionary of findings
        """
        results = {
            'vulnerabilities': [],
            'exploits': [],
            'recommendations': []
        }

        log_callback(f"[*] Search type: {search_type}", 'info')
        log_callback(f"[*] Query: {query}", 'info')

        # Handle different search types
        if search_type == 'cve':
            results = self._search_by_cve(query, log_callback)
        elif search_type == 'product':
            results = self._search_by_product(query, filters, log_callback)
        elif search_type == 'keyword':
            results = self._search_by_keyword(query, filters, log_callback)

        # Search for exploits
        log_callback("\n[*] Searching for known exploits...", 'info')
        exploits = self._search_exploits(query, log_callback)
        results['exploits'] = exploits

        # Generate recommendations
        self._generate_recommendations(results, log_callback)

        return results

    def _search_by_cve(self, cve_id: str, log_callback: Callable) -> Dict:
        """Search for a specific CVE."""
        results = {'vulnerabilities': [], 'exploits': [], 'recommendations': []}

        # Normalize CVE ID
        cve_id = cve_id.upper().strip()
        if not cve_id.startswith('CVE-'):
            cve_id = 'CVE-' + cve_id

        log_callback(f"\n[*] Looking up {cve_id}...", 'info')

        try:
            # Query NVD API
            params = {'cveId': cve_id}
            response = self.session.get(self.nvd_api, params=params, timeout=self.timeout)

            if response.status_code == 200:
                data = response.json()
                vulns = data.get('vulnerabilities', [])

                if vulns:
                    vuln = vulns[0]['cve']
                    vuln_info = self._parse_nvd_vuln(vuln)
                    results['vulnerabilities'].append(vuln_info)

                    self._display_vuln_details(vuln_info, log_callback)
                else:
                    log_callback(f"[-] {cve_id} not found in NVD database", 'warning')
            else:
                log_callback(f"[!] NVD API error: {response.status_code}", 'error')

        except Exception as e:
            log_callback(f"[!] Error querying NVD: {str(e)}", 'error')

        return results

    def _search_by_product(self, product_query: str, filters: Dict,
                           log_callback: Callable) -> Dict:
        """Search vulnerabilities by product name."""
        results = {'vulnerabilities': [], 'exploits': [], 'recommendations': []}

        # Parse product and version
        parts = product_query.lower().split()
        product = parts[0] if parts else ''
        version = parts[1] if len(parts) > 1 else None

        log_callback(f"\n[*] Searching vulnerabilities for: {product}", 'info')
        if version:
            log_callback(f"[*] Version filter: {version}", 'info')

        # Check for notable CVEs first
        notable = self._check_notable_cves(product, log_callback)
        if notable:
            log_callback(f"\n[+] Found {len(notable)} notable vulnerabilities!", 'warning')

        try:
            # Build NVD query
            params = {
                'keywordSearch': product,
                'resultsPerPage': 50
            }

            if version:
                params['keywordSearch'] = f"{product} {version}"

            response = self.session.get(self.nvd_api, params=params, timeout=self.timeout)

            if response.status_code == 200:
                data = response.json()
                vulns = data.get('vulnerabilities', [])

                log_callback(f"[+] Found {len(vulns)} total CVEs", 'info')

                # Process and filter vulnerabilities
                for vuln_data in vulns:
                    vuln = vuln_data['cve']
                    vuln_info = self._parse_nvd_vuln(vuln)

                    # Apply filters
                    if self._apply_filters(vuln_info, filters):
                        results['vulnerabilities'].append(vuln_info)

                # Sort by CVSS score
                results['vulnerabilities'].sort(
                    key=lambda x: x.get('cvss_score', 0), reverse=True
                )

                # Display top results
                log_callback(f"\n[+] {len(results['vulnerabilities'])} CVEs match your filters:", 'success')
                for i, vuln in enumerate(results['vulnerabilities'][:10]):
                    self._display_vuln_summary(vuln, log_callback)

                if len(results['vulnerabilities']) > 10:
                    log_callback(f"\n[*] ... and {len(results['vulnerabilities']) - 10} more", 'info')

            else:
                log_callback(f"[!] NVD API error: {response.status_code}", 'error')

        except Exception as e:
            log_callback(f"[!] Error querying NVD: {str(e)}", 'error')

        return results

    def _search_by_keyword(self, keyword: str, filters: Dict,
                           log_callback: Callable) -> Dict:
        """Search vulnerabilities by keyword."""
        results = {'vulnerabilities': [], 'exploits': [], 'recommendations': []}

        log_callback(f"\n[*] Keyword search: {keyword}", 'info')

        try:
            params = {
                'keywordSearch': keyword,
                'resultsPerPage': 30
            }

            response = self.session.get(self.nvd_api, params=params, timeout=self.timeout)

            if response.status_code == 200:
                data = response.json()
                vulns = data.get('vulnerabilities', [])

                for vuln_data in vulns:
                    vuln = vuln_data['cve']
                    vuln_info = self._parse_nvd_vuln(vuln)

                    if self._apply_filters(vuln_info, filters):
                        results['vulnerabilities'].append(vuln_info)

                results['vulnerabilities'].sort(
                    key=lambda x: x.get('cvss_score', 0), reverse=True
                )

                log_callback(f"[+] Found {len(results['vulnerabilities'])} matching CVEs", 'success')

                for vuln in results['vulnerabilities'][:10]:
                    self._display_vuln_summary(vuln, log_callback)

            else:
                log_callback(f"[!] NVD API error: {response.status_code}", 'error')

        except Exception as e:
            log_callback(f"[!] Error querying NVD: {str(e)}", 'error')

        return results

    def _parse_nvd_vuln(self, vuln: Dict) -> Dict:
        """Parse NVD vulnerability data into a cleaner format."""
        cve_id = vuln.get('id', 'Unknown')

        # Get description
        descriptions = vuln.get('descriptions', [])
        description = ''
        for desc in descriptions:
            if desc.get('lang') == 'en':
                description = desc.get('value', '')
                break

        # Get CVSS score
        cvss_score = 0.0
        severity = 'Unknown'
        metrics = vuln.get('metrics', {})

        # Try CVSS 3.1 first, then 3.0, then 2.0
        for cvss_version in ['cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2']:
            if cvss_version in metrics:
                cvss_data = metrics[cvss_version][0]
                if 'cvssData' in cvss_data:
                    cvss_score = cvss_data['cvssData'].get('baseScore', 0.0)
                    severity = cvss_data['cvssData'].get('baseSeverity', 'Unknown')
                    break

        # Get references
        references = []
        for ref in vuln.get('references', [])[:5]:
            references.append({
                'url': ref.get('url'),
                'source': ref.get('source'),
                'tags': ref.get('tags', [])
            })

        # Check for exploit tags
        has_exploit = any(
            'Exploit' in ref.get('tags', [])
            for ref in vuln.get('references', [])
        )

        # Get affected products
        affected = []
        configs = vuln.get('configurations', [])
        for config in configs[:3]:
            nodes = config.get('nodes', [])
            for node in nodes:
                cpe_matches = node.get('cpeMatch', [])
                for cpe in cpe_matches[:3]:
                    affected.append(cpe.get('criteria', ''))

        # Get published date
        published = vuln.get('published', '')[:10]

        return {
            'cve_id': cve_id,
            'description': description[:500] + '...' if len(description) > 500 else description,
            'cvss_score': cvss_score,
            'severity': severity,
            'references': references,
            'has_exploit': has_exploit,
            'affected': affected,
            'published': published
        }

    def _apply_filters(self, vuln: Dict, filters: Dict) -> bool:
        """Apply filters to a vulnerability."""
        score = vuln.get('cvss_score', 0)
        has_exploit = vuln.get('has_exploit', False)

        # If no filters selected, return all
        if not filters.get('critical') and not filters.get('high') and not filters.get('exploit_avail'):
            return True

        passes = False

        if filters.get('critical') and score >= 9.0:
            passes = True
        if filters.get('high') and 7.0 <= score < 9.0:
            passes = True
        if filters.get('exploit_avail') and has_exploit:
            passes = True

        return passes

    def _check_notable_cves(self, product: str, log_callback: Callable) -> List[str]:
        """Check for notable CVEs associated with a product."""
        product_lower = product.lower()
        notable = []

        for key, cves in self.notable_cves.items():
            if key in product_lower or product_lower in key:
                notable.extend(cves)
                log_callback(f"\n[!] Notable {key.upper()} vulnerabilities:", 'warning')
                for cve in cves:
                    log_callback(f"    - {cve}", 'warning')

        return notable

    def _search_exploits(self, query: str, log_callback: Callable) -> List[Dict]:
        """Search for exploits (provides guidance for manual search)."""
        exploits = []

        log_callback("\n[*] Exploit Search Resources:", 'header')
        log_callback("", 'info')

        # Provide search suggestions
        search_term = query.replace(' ', '+')

        resources = [
            ('Exploit-DB', f'https://www.exploit-db.com/search?q={search_term}'),
            ('GitHub PoCs', f'https://github.com/search?q={search_term}+POC&type=repositories'),
            ('Packet Storm', f'https://packetstormsecurity.com/search/?q={search_term}'),
            ('Rapid7', f'https://www.rapid7.com/db/?q={search_term}')
        ]

        for name, url in resources:
            log_callback(f"[+] {name}: {url}", 'info')
            exploits.append({'source': name, 'url': url})

        # Provide searchsploit command
        log_callback(f"\n[*] Local searchsploit command:", 'header')
        log_callback(f"    searchsploit {query}", 'info')

        return exploits

    def _display_vuln_details(self, vuln: Dict, log_callback: Callable):
        """Display detailed vulnerability information."""
        log_callback(f"\n{'='*60}", 'header')
        log_callback(f"[+] {vuln['cve_id']}", 'header')
        log_callback(f"{'='*60}", 'header')

        # Severity with color coding
        severity = vuln.get('severity', 'Unknown')
        score = vuln.get('cvss_score', 0)

        if score >= 9.0:
            tag = 'error'
        elif score >= 7.0:
            tag = 'warning'
        else:
            tag = 'info'

        log_callback(f"\n[*] CVSS Score: {score} ({severity})", tag)

        log_callback(f"\n[*] Description:", 'info')
        log_callback(f"    {vuln['description']}", 'info')

        log_callback(f"\n[*] Published: {vuln.get('published', 'Unknown')}", 'info')

        if vuln.get('has_exploit'):
            log_callback(f"\n[!] EXPLOIT AVAILABLE", 'error')

        if vuln.get('affected'):
            log_callback(f"\n[*] Affected Products:", 'info')
            for product in vuln['affected'][:5]:
                log_callback(f"    - {product}", 'info')

        if vuln.get('references'):
            log_callback(f"\n[*] References:", 'info')
            for ref in vuln['references'][:5]:
                tags = ', '.join(ref.get('tags', []))
                tag_str = f" [{tags}]" if tags else ""
                log_callback(f"    - {ref['url']}{tag_str}", 'info')

    def _display_vuln_summary(self, vuln: Dict, log_callback: Callable):
        """Display a summary line for a vulnerability."""
        cve_id = vuln['cve_id']
        score = vuln.get('cvss_score', 0)
        severity = vuln.get('severity', 'N/A')
        has_exploit = "[EXPLOIT]" if vuln.get('has_exploit') else ""

        # Color based on severity
        if score >= 9.0:
            tag = 'error'
        elif score >= 7.0:
            tag = 'warning'
        else:
            tag = 'info'

        desc = vuln['description'][:60] + '...' if len(vuln['description']) > 60 else vuln['description']

        log_callback(f"\n[+] {cve_id} (CVSS: {score} - {severity}) {has_exploit}", tag)
        log_callback(f"    {desc}", 'info')

    def _generate_recommendations(self, results: Dict, log_callback: Callable):
        """Generate recommendations based on findings."""
        log_callback(f"\n{'='*60}", 'header')
        log_callback("[*] RECOMMENDATIONS", 'header')
        log_callback(f"{'='*60}", 'header')

        vulns = results.get('vulnerabilities', [])
        critical_count = sum(1 for v in vulns if v.get('cvss_score', 0) >= 9.0)
        exploit_count = sum(1 for v in vulns if v.get('has_exploit'))

        if critical_count > 0:
            log_callback(f"\n[!] {critical_count} CRITICAL vulnerabilities found!", 'error')
            log_callback("    - Prioritize immediate patching", 'info')
            log_callback("    - Check if systems are exposed", 'info')

        if exploit_count > 0:
            log_callback(f"\n[!] {exploit_count} vulnerabilities have known exploits!", 'warning')
            log_callback("    - High priority for remediation", 'info')
            log_callback("    - Test in lab environment first", 'info')

        log_callback("\n[*] Next Steps:", 'header')
        log_callback("    1. Verify affected versions match your target", 'info')
        log_callback("    2. Search for public PoCs (GitHub, Exploit-DB)", 'info')
        log_callback("    3. Check Metasploit for available modules", 'info')
        log_callback("    4. Review patch status and workarounds", 'info')
        log_callback("    5. Document findings for report", 'info')

        if results.get('exploits'):
            log_callback("\n[*] Exploit Resources:", 'header')
            for exp in results['exploits'][:3]:
                log_callback(f"    - {exp['source']}: {exp['url']}", 'info')
