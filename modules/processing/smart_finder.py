"""Smart Finder Module - Identifies interesting URLs and sensitive files with strict cross-category deduplication."""

import re
from typing import List, Dict, Set, Tuple, Any
from urllib.parse import urlparse, parse_qs, unquote
from collections import defaultdict
from ..base_module import BaseModule, ModuleResult
from core.context import ReconContext
from utils.url_filter import URLFilter



class SmartFinderModule(BaseModule):
    """Smart discovery of interesting URLs and sensitive files with strict mutual exclusion."""
    
    @property
    def dependencies(self) -> list:
        return ['katana', 'wayback', 'httpx']
    
    @property
    def output_keys(self) -> list:
        return ['smart_findings']
    
    # Sensitive file extensions - only truly sensitive ones
    SENSITIVE_EXTENSIONS = {
        'config': ['.env', '.config', '.conf', '.ini', '.cfg', '.yaml', '.yml', '.properties', '.toml'],
        'backup': ['.bak', '.backup', '.old', '.orig', '.save', '.tmp', '.swp', '.~'],
        'database': ['.sql', '.db', '.sqlite', '.sqlite3', '.dump', '.dmp', '.pgdump'],
        'credentials': ['.pem', '.key', '.crt', '.cer', '.p12', '.pfx', '.keystore', '.jks', '.secret', '.token'],
        'logs': ['.log', '.logs', '.debug', '.trace', '.error'],
        'archive': ['.zip', '.tar', '.gz', '.tgz', '.7z', '.rar', '.bz2'],
    }
    
    # Target keywords in paths
    INTERESTING_KEYWORDS = {
        'admin': [r'/admin\b', r'/administrator\b', r'/dashboard\b', r'/controlpanel\b', r'/manage\b', r'/manager\b', r'/cp\b', r'/moderator\b'],
        'auth': [r'/login\b', r'/signin\b', r'/auth\b', r'/authenticate\b', r'/oauth\b', r'/sso\b', r'/authorize\b'],
        'api': [r'/api/', r'/graphql\b', r'/rest/', r'/swagger\b', r'/openapi\b', r'/v1/', r'/v2/', r'/v3/'],
        'upload': [r'/upload\b', r'/file-upload\b', r'/image-upload\b', r'/media-upload\b', r'/import\b'],
        'download': [r'/download\b', r'/export\b', r'/backup-download\b', r'/get-file\b'],
        'debug': [r'/debug\b', r'/test\b', r'/staging\b', r'/sandbox\b', r'/beta\b', r'/internal\b'],
        'config': [r'/config\b', r'/settings\b', r'/setup\b', r'/install\b', r'/phpinfo\b', r'/\.git/', r'/\.svn/'],
        'database': [r'/db\b', r'/database\b', r'/mysql\b', r'/postgres\b', r'/phpmyadmin\b', r'/adminer\b', r'/mongodb\b'],
        'payment': [r'/payment\b', r'/checkout\b', r'/cart\b', r'/order\b', r'/invoice\b', r'/billing\b', r'/subscription\b'],
        'profile': [r'/profile\b', r'/account\b', r'/user\b', r'/member\b', r'/my-account\b'],
        'password': [r'/reset-password\b', r'/forgot-password\b', r'/change-password\b', r'/recovery\b'],
        'register': [r'/register\b', r'/signup\b', r'/join\b', r'/create-account\b'],
    }
    
    # High-value endpoints
    HIGH_VALUE_ENDPOINTS = [
        'graphql', 'playground', 'voyager',
        'swagger', 'api-docs', 'openapi', 'redoc',
        'phpmyadmin', 'adminer', 'phpinfo',
        'jenkins', 'jira', 'confluence', 'gitlab',
        'actuator', 'health', 'metrics', 'env', 'heapdump',
        'wp-admin', 'wp-login'
    ]
    
    async def run(self, context: ReconContext) -> ModuleResult:
        """Find interesting URLs and sensitive files with strict single-category output allocation."""
        
        self.logger.info(f"Smart scanning {len(context.urls)} URLs for categorized findings")
        
        raw_categorized = {
            'sensitive_files': [],
            'exposed_configs': [],
            'admin_panels': [],
            'api_endpoints': [],
            'high_value_endpoints': [],
            'interesting_urls': [],
        }
        
        # Analyze each URL
        for url in context.urls:
            self._analyze_url(url, raw_categorized)
        
        # Analyze subdomains for interesting patterns
        for subdomain in context.subdomains:
            self._analyze_subdomain(subdomain, raw_categorized)
        
        # Perform strict hierarchical single-category deduplication
        # Priority order: sensitive_files > exposed_configs > admin_panels > api_endpoints > high_value_endpoints > interesting_urls
        categorized_urls = self._enforce_strict_single_category(raw_categorized)

        # Apply structural pattern clustering for interesting_urls to prevent URL spam
        if categorized_urls['interesting_urls']:
            clustered_urls = URLFilter.cluster_and_deduplicate_urls(
                [item['url'] for item in categorized_urls['interesting_urls']],
                max_samples_per_pattern=5
            )
            clustered_set = set(clustered_urls)
            categorized_urls['interesting_urls'] = [
                item for item in categorized_urls['interesting_urls'] if item['url'] in clustered_set
            ]

        findings = {
            'sensitive_files': categorized_urls['sensitive_files'],
            'exposed_configs': categorized_urls['exposed_configs'],
            'admin_panels': categorized_urls['admin_panels'],
            'api_endpoints': categorized_urls['api_endpoints'],
            'high_value_endpoints': categorized_urls['high_value_endpoints'],
            'interesting_urls': categorized_urls['interesting_urls'],
            'statistics': {}
        }
        
        # Generate statistics
        findings['statistics'] = {
            'total_sensitive_files': len(findings['sensitive_files']),
            'total_exposed_configs': len(findings['exposed_configs']),
            'total_admin_panels': len(findings['admin_panels']),
            'total_api_endpoints': len(findings['api_endpoints']),
            'total_high_value': len(findings['high_value_endpoints']),
            'total_interesting_urls': len(findings['interesting_urls']),
        }
        
        self.logger.info(f"Smart finder completed: {findings['statistics']}")
        
        # Save findings to context
        context.module_results['smart_findings'] = findings
        
        total_findings = sum([v for v in findings['statistics'].values() if isinstance(v, int)])
        
        return ModuleResult(
            success=True,
            data=findings,
            metadata={'total_findings': total_findings}
        )
    
    def _enforce_strict_single_category(self, raw_categorized: Dict[str, List[Dict]]) -> Dict[str, List[Dict]]:
        """Ensure each URL appears in AT MOST ONE categorized finding list based on priority."""
        priority_order = [
            'sensitive_files',
            'exposed_configs',
            'admin_panels',
            'api_endpoints',
            'high_value_endpoints',
            'interesting_urls'
        ]

        seen_urls: Set[str] = set()
        final_categorized: Dict[str, List[Dict]] = {cat: [] for cat in priority_order}

        for cat in priority_order:
            for item in raw_categorized.get(cat, []):
                norm_url = URLFilter.normalize_url(item['url'])
                if norm_url and norm_url not in seen_urls:
                    seen_urls.add(norm_url)
                    # Use normalized URL
                    item_copy = dict(item)
                    item_copy['url'] = norm_url
                    final_categorized[cat].append(item_copy)

        return final_categorized

    def _is_ignored(self, url: str) -> bool:
        """Check if URL should be ignored using URLFilter noise detection."""
        return URLFilter.is_static_asset(url) or URLFilter.is_third_party_noise(url)
    
    def _analyze_url(self, url: str, raw_categorized: Dict) -> None:
        """Analyze a single URL for interesting patterns and place into candidate buckets."""
        
        # Skip ignored URLs
        if self._is_ignored(url):
            return
        
        parsed = urlparse(url)
        path = parsed.path.lower()
        
        # 1. Check for sensitive file extensions
        is_sensitive = False
        for category, extensions in self.SENSITIVE_EXTENSIONS.items():
            for ext in extensions:
                if path.endswith(ext):
                    raw_categorized['sensitive_files'].append({
                        'url': url,
                        'category': category,
                        'type': 'file_extension'
                    })
                    is_sensitive = True
                    break
            if is_sensitive:
                break
        
        # 2. Check for exposed configs
        if any(pattern in path for pattern in ['/config/', '/settings/', '/setup/', '/install/', 'phpinfo']):
            if any(ext in path for ext in ['.php', '.json', '.xml', '.yml', '.yaml', '.env', '.ini', '.conf']):
                raw_categorized['exposed_configs'].append({
                    'url': url,
                    'pattern': 'config_exposure',
                    'type': 'exposed_config'
                })
        
        # 3. Check for high-value endpoints
        for endpoint in self.HIGH_VALUE_ENDPOINTS:
            if f'/{endpoint}' in path or path.endswith(f'/{endpoint}'):
                raw_categorized['high_value_endpoints'].append({
                    'url': url,
                    'endpoint': endpoint,
                    'type': 'high_value'
                })

        # 4. Check for interesting patterns/keywords in path
        for category, regex_patterns in self.INTERESTING_KEYWORDS.items():
            for pattern in regex_patterns:
                if re.search(pattern, path):
                    finding = {
                        'url': url,
                        'category': category,
                        'pattern': pattern,
                        'type': 'path_keyword'
                    }
                    
                    if category == 'admin':
                        raw_categorized['admin_panels'].append(finding)
                    elif category == 'api':
                        raw_categorized['api_endpoints'].append(finding)
                    else:
                        raw_categorized['interesting_urls'].append(finding)
                    break
    
    def _analyze_subdomain(self, subdomain: str, raw_categorized: Dict) -> None:
        """Analyze subdomain for interesting patterns."""
        
        sub_lower = subdomain.lower()
        
        interesting_prefixes = {
            'admin': 'admin_panel',
            'dashboard': 'admin_panel',
            'control': 'admin_panel',
            'api': 'api_endpoint',
            'graphql': 'api_endpoint',
            'dev': 'development',
            'staging': 'development',
            'test': 'development',
            'sandbox': 'development',
            'internal': 'internal',
            'vpn': 'internal',
            'mail': 'mail_server',
            'jenkins': 'ci_cd',
            'gitlab': 'version_control',
        }
        
        for prefix, category in interesting_prefixes.items():
            if sub_lower.startswith(f"{prefix}.") or f".{prefix}." in sub_lower:
                target_url = f"http://{subdomain}"
                finding = {
                    'url': target_url,
                    'category': category,
                    'prefix': prefix,
                    'type': 'subdomain_pattern'
                }
                if category == 'admin_panel':
                    raw_categorized['admin_panels'].append(finding)
                elif category == 'api_endpoint':
                    raw_categorized['api_endpoints'].append(finding)
                else:
                    raw_categorized['interesting_urls'].append(finding)
                break
    
    def update_context(self, context: ReconContext, result: ModuleResult) -> None:
        """Update context with smart findings and sync to disk."""
        if result.success and result.data:
            context.module_results['smart_findings'] = result.data
            
            # Add high-risk findings as vulnerabilities
            for finding in result.data.get('sensitive_files', []):
                if finding.get('category') in ['credentials', 'database']:
                    context.add_vulnerability(
                        vuln_type="Sensitive File Exposure",
                        location=finding['url'],
                        evidence=f"Exposed {finding['category']} file",
                        severity="high"
                    )
            
            for finding in result.data.get('exposed_configs', []):
                context.add_vulnerability(
                    vuln_type="Configuration Exposure",
                    location=finding['url'],
                    evidence="Exposed configuration file",
                    severity="medium"
                )