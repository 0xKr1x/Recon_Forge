"""Scoring Engine Module - Prioritizes targets based on multiple factors."""

import json
import re
from typing import Dict, List, Set, Tuple, Any
from urllib.parse import urlparse, parse_qs
from collections import defaultdict
from dataclasses import dataclass, field
from ..base_module import BaseModule, ModuleResult
from core.context import ReconContext


@dataclass
class ScoredURL:
    """Represents a scored URL with metadata."""
    url: str
    normalized_url: str
    score: int
    tags: List[str]
    reasons: List[str]
    
    def to_dict(self) -> Dict:
        return {
            'url': self.url,
            'normalized_url': self.normalized_url,
            'score': self.score,
            'tags': self.tags,
            'reasons': self.reasons
        }


class ScoringEngineModule(BaseModule):
    """Smart scoring engine to prioritize high-value targets."""
    
    @property
    def dependencies(self) -> list:
        return ['smart_finder', 'gf_patterns']
    
    @property
    def output_keys(self) -> list:
        return ['scored_urls', 'priority_targets']
    
    # Default scoring weights (can be overridden by config)
    DEFAULT_WEIGHTS = {
        'keywords': {
            'admin': 5,
            'login': 5,
            'auth': 5,
            'api': 4,
            'graphql': 5,
            'debug': 6,
            'test': 2,
            'dev': 2,
            'staging': 3,
            'internal': 6,
            'private': 5,
            'confidential': 7,
            'backup': 4,
            'config': 5,
            'settings': 3,
            'dashboard': 4,
            'manage': 3,
            'control': 4,
            'upload': 5,
            'download': 3,
            'export': 3,
            'import': 4,
            'payment': 6,
            'checkout': 5,
            'order': 4,
            'invoice': 5,
            'billing': 5,
        },
        'parameters': {
            'id': 4,
            'user': 5,
            'user_id': 6,
            'account': 5,
            'account_id': 6,
            'profile': 4,
            'profile_id': 5,
            'order': 4,
            'order_id': 5,
            'redirect': 6,
            'url': 6,
            'return': 5,
            'next': 5,
            'callback': 5,
            'file': 6,
            'path': 5,
            'dir': 5,
            'document': 4,
            'search': 3,
            'query': 3,
            'q': 3,
            'keyword': 3,
            'email': 4,
            'phone': 3,
            'token': 6,
            'secret': 7,
            'key': 6,
            'api_key': 7,
            'auth': 6,
            'password': 8,
            'passwd': 8,
            'pwd': 7,
        },
        'gf_matches': {
            'xss': 6,
            'sqli': 7,
            'idor': 6,
            'ssrf': 7,
            'rce': 8,
            'lfi': 7,
            'redirect': 4,
            'ssti': 7,
            'debug_logic': 3,
            'interestingparams': 2,
        },
        'endpoint_types': {
            'api_endpoint': 4,
            'admin_panel': 6,
            'high_value': 5,
            'sensitive_file': 6,
            'exposed_config': 7,
        },
        'http_methods': {
            'GET': 1,
            'POST': 3,
            'PUT': 4,
            'DELETE': 5,
            'PATCH': 4,
        }
    }
    
    # Tag categories
    TAG_CATEGORIES = {
        'admin': ['admin', 'dashboard', 'control', 'manage', 'moderator'],
        'auth': ['login', 'signin', 'auth', 'authenticate', 'oauth', 'sso'],
        'api': ['api', 'graphql', 'rest', 'webservice', 'endpoint'],
        'debug': ['debug', 'test', 'dev', 'staging', 'sandbox'],
        'sensitive': ['password', 'secret', 'token', 'key', 'credential'],
        'idor': ['id', 'user_id', 'account_id', 'profile_id', 'order_id'],
        'upload': ['upload', 'import', 'media', 'attachment'],
        'download': ['download', 'export', 'backup'],
        'payment': ['payment', 'checkout', 'cart', 'order', 'invoice', 'billing'],
    }
    
    async def run(self, context: ReconContext) -> ModuleResult:
        """Score all URLs and generate priority targets."""
        
        if not context.urls:
            self.logger.warning("No URLs to score")
            return ModuleResult(success=False, error="No URLs", metadata={'skipped': True})
        
        self.logger.info(f"🎯 Scoring Engine: Analyzing {len(context.urls)} URLs")
        
        # Load weights from config or use defaults
        weights = self.config.get('scoring', {}).get('weights', self.DEFAULT_WEIGHTS)
        threshold = self.config.get('scoring', {}).get('threshold', 5)
        
        # Get GF findings for vulnerability mapping
        gf_findings = self._get_gf_findings(context)
        
        # Get smart finder findings
        smart_findings = self._get_smart_findings(context)
        
        # Score each URL
        scored_urls = []
        url_cache = {}  # Cache for normalized URLs to avoid duplicate processing
        
        for url in context.urls:
            # Normalize URL (remove parameter values)
            normalized_url = self._normalize_url(url)
            
            # Skip if we've already processed this normalized URL
            if normalized_url in url_cache:
                cached = url_cache[normalized_url]
                # Merge tags and reasons
                cached.tags = list(set(cached.tags + self._get_tags_for_url(url)))
                cached.reasons = list(set(cached.reasons + self._get_reasons_for_url(url, gf_findings, smart_findings)))
                cached.score = self._calculate_score(cached.reasons, weights)
                continue
            
            # Calculate score and metadata
            reasons = self._get_reasons_for_url(url, gf_findings, smart_findings)
            score = self._calculate_score(reasons, weights)
            tags = self._get_tags_for_url(url)
            
            scored = ScoredURL(
                url=url,
                normalized_url=normalized_url,
                score=score,
                tags=tags,
                reasons=reasons
            )
            
            scored_urls.append(scored)
            url_cache[normalized_url] = scored
        
        # Filter by threshold and sort
        priority_urls = [u for u in scored_urls if u.score >= threshold]
        priority_urls.sort(key=lambda x: x.score, reverse=True)
        
        # Get top 50
        top_50 = priority_urls[:50]
        
        self.logger.info(f"✅ Scoring Engine: Scored {len(scored_urls)} URLs, {len(priority_urls)} above threshold, top score: {top_50[0].score if top_50 else 0}")
        
        # Show top 5 for visibility
        for i, url in enumerate(top_50[:5], 1):
            self.logger.info(f"   #{i} [{url.score}] {url.url[:80]}... - {', '.join(url.tags[:3])}")
        
        # Store in context
        context.module_results['scored_urls'] = [u.to_dict() for u in scored_urls]
        context.module_results['priority_targets'] = [u.to_dict() for u in top_50]
        
        return ModuleResult(
            success=True,
            data={
                'scored_urls': [u.to_dict() for u in scored_urls],
                'priority_targets': [u.to_dict() for u in top_50],
                'statistics': {
                    'total_scored': len(scored_urls),
                    'above_threshold': len(priority_urls),
                    'top_score': top_50[0].score if top_50 else 0,
                    'average_score': sum(u.score for u in scored_urls) / len(scored_urls) if scored_urls else 0
                }
            },
            metadata={
                'source': 'scoring_engine',
                'total_scored': len(scored_urls),
                'priority_count': len(priority_urls)
            }
        )
    
    def _normalize_url(self, url: str) -> str:
        """Normalize URL by removing parameter values."""
        parsed = urlparse(url)
        
        # Remove parameter values but keep parameter names
        params = parse_qs(parsed.query)
        if params:
            # Keep parameter names only (remove values)
            normalized_query = '&'.join(params.keys())
            normalized_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{normalized_query}"
        else:
            normalized_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        
        # Remove trailing slash for consistency
        if normalized_url.endswith('/') and len(normalized_url) > 8:
            normalized_url = normalized_url[:-1]
        
        return normalized_url.lower()
    
    def _get_reasons_for_url(self, url: str, gf_findings: Dict, smart_findings: Dict) -> List[str]:
        """Get all reasons why a URL should be scored."""
        reasons = []
        url_lower = url.lower()
        parsed = urlparse(url)
        path = parsed.path.lower()
        params = parse_qs(parsed.query)
        
        # Check keywords in path
        weights = self.config.get('scoring', {}).get('weights', self.DEFAULT_WEIGHTS)
        for keyword, weight in weights.get('keywords', {}).items():
            if keyword in path:
                reasons.append(f"keyword_{keyword}_{weight}")
        
        # Check parameters
        for param in params.keys():
            param_lower = param.lower()
            for pname, weight in weights.get('parameters', {}).items():
                if pname == param_lower or pname in param_lower:
                    reasons.append(f"param_{param_lower}_{weight}")
                    break
            else:
                # Any parameter not matched gets base score
                reasons.append(f"param_any_2")
        
        # Check GF matches
        for vuln_type, weight in weights.get('gf_matches', {}).items():
            if url in gf_findings.get(vuln_type, []):
                reasons.append(f"gf_{vuln_type}_{weight}")
        
        # Check endpoint types from smart finder
        if smart_findings.get('api_endpoints'):
            for endpoint in smart_findings['api_endpoints']:
                if endpoint.get('url') == url:
                    reasons.append(f"endpoint_api_{weights.get('endpoint_types', {}).get('api_endpoint', 4)}")
        
        if smart_findings.get('admin_panels'):
            for panel in smart_findings['admin_panels']:
                if panel.get('url') == url:
                    reasons.append(f"endpoint_admin_{weights.get('endpoint_types', {}).get('admin_panel', 6)}")
        
        if smart_findings.get('high_value_endpoints'):
            for hv in smart_findings['high_value_endpoints']:
                if hv.get('url') == url:
                    reasons.append(f"endpoint_highvalue_{weights.get('endpoint_types', {}).get('high_value', 5)}")
        
        if smart_findings.get('sensitive_files'):
            for sf in smart_findings['sensitive_files']:
                if sf.get('url') == url:
                    reasons.append(f"endpoint_sensitive_{weights.get('endpoint_types', {}).get('sensitive_file', 6)}")
        
        if smart_findings.get('exposed_configs'):
            for ec in smart_findings['exposed_configs']:
                if ec.get('url') == url:
                    reasons.append(f"endpoint_config_{weights.get('endpoint_types', {}).get('exposed_config', 7)}")
        
        return reasons
    
    def _get_tags_for_url(self, url: str) -> List[str]:
        """Generate tags for a URL based on its characteristics."""
        tags = set()
        url_lower = url.lower()
        parsed = urlparse(url)
        path = parsed.path.lower()
        params = parse_qs(parsed.query)
        
        # Check keyword-based tags
        for category, keywords in self.TAG_CATEGORIES.items():
            for keyword in keywords:
                if keyword in path:
                    tags.add(category)
        
        # Parameter-based tags
        for param in params.keys():
            param_lower = param.lower()
            if any(x in param_lower for x in ['id', 'user', 'account', 'profile']):
                tags.add('idor_candidate')
            if any(x in param_lower for x in ['redirect', 'url', 'return', 'next']):
                tags.add('redirect_candidate')
            if any(x in param_lower for x in ['file', 'path', 'dir', 'document']):
                tags.add('lfi_candidate')
        
        # Path-based tags
        if any(x in path for x in ['/api/', '/v1/', '/v2/', '/v3/', '/graphql']):
            tags.add('api')
        if any(x in path for x in ['/admin', '/dashboard', '/control', '/manage']):
            tags.add('admin')
        if any(x in path for x in ['/login', '/signin', '/auth', '/oauth']):
            tags.add('auth')
        if any(x in path for x in ['/debug', '/test', '/dev', '/staging']):
            tags.add('debug')
        if any(x in path for x in ['/upload', '/import', '/media']):
            tags.add('upload')
        if any(x in path for x in ['/download', '/export', '/backup']):
            tags.add('download')
        if any(x in path for x in ['/payment', '/checkout', '/order', '/invoice']):
            tags.add('payment')
        
        return list(tags)
    
    def _get_gf_findings(self, context: ReconContext) -> Dict[str, Set[str]]:
        """Extract GF findings from context."""
        gf_findings = defaultdict(set)
        
        if 'gf_findings' in context.module_results:
            gf_data = context.module_results['gf_findings']
            if isinstance(gf_data, dict) and 'data' in gf_data:
                findings = gf_data['data'].get('findings', {})
                for vuln_type, vulns in findings.items():
                    for vuln in vulns:
                        if isinstance(vuln, dict):
                            url = vuln.get('url', '')
                        else:
                            url = str(vuln)
                        if url:
                            gf_findings[vuln_type].add(url)
        
        return dict(gf_findings)
    
    def _get_smart_findings(self, context: ReconContext) -> Dict[str, List]:
        """Extract smart finder findings from context."""
        smart_findings = {
            'api_endpoints': [],
            'admin_panels': [],
            'high_value_endpoints': [],
            'sensitive_files': [],
            'exposed_configs': []
        }
        
        if 'smart_findings' in context.module_results:
            findings = context.module_results['smart_findings']
            if isinstance(findings, dict):
                for key in smart_findings.keys():
                    if key in findings:
                        smart_findings[key] = findings[key]
        
        return smart_findings
    
    def _calculate_score(self, reasons: List[str], weights: Dict) -> int:
        """Calculate total score based on reasons."""
        total = 0
        for reason in reasons:
            # Extract weight from reason string (format: type_value_weight)
            parts = reason.split('_')
            if len(parts) >= 3:
                try:
                    weight = int(parts[-1])
                    total += weight
                except ValueError:
                    pass
        return total
    
    def update_context(self, context: ReconContext, result: ModuleResult) -> None:
        """Update context with scored URLs."""
        if result.success and result.data:
            context.module_results['scored_urls'] = result.data['scored_urls']
            context.module_results['priority_targets'] = result.data['priority_targets']
            
            # Add high-scoring URLs as vulnerabilities
            for target in result.data['priority_targets'][:10]:  # Top 10
                context.add_vulnerability(
                    vuln_type="PRIORITY_TARGET",
                    location=target['url'],
                    evidence=f"Score: {target['score']}, Tags: {', '.join(target['tags'])}",
                    severity="info"
                )