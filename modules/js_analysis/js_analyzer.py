"""Advanced JavaScript Analysis Module - Downloads and analyzes JS files for secrets, endpoints, parameters, and DOM XSS sinks."""

import asyncio
import hashlib
import json
import re
import urllib.request
import urllib.parse
from pathlib import Path
from typing import Dict, List, Set, Any, Tuple, Optional

from ..base_module import BaseModule, ModuleResult
from core.context import ReconContext
from utils.url_filter import URLFilter


class JSAnalyzerModule(BaseModule):
    """Advanced JavaScript analysis module."""

    @property
    def dependencies(self) -> list:
        # Runs after URL discovery modules
        return ['katana', 'wayback', 'httpx']

    @property
    def output_keys(self) -> list:
        return ['js_analysis']

    # Regex patterns for secret & indicator detection
    PATTERNS_SECRETS = {
        'firebase_db': [
            r'https://[a-zA-Z0-9\-]+\.firebaseio\.com',
            r'https://[a-zA-Z0-9\-]+\.firebaseapp\.com'
        ],
        'firebase_config': [
            r'apiKey:\s*["\'](AIzaSy[0-9A-Za-z-_]{35})["\']',
            r'authDomain:\s*["\'][^"\']+["\']',
            r'databaseURL:\s*["\'][^"\']+["\']'
        ],
        'stripe_secret_key': [
            r'sk_live_[0-9a-zA-Z]{24,}',
            r'sk_test_[0-9a-zA-Z]{24,}'
        ],
        'paypal_secret': [
            r'access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}',
            r'client_id=[a-zA-Z0-9_-]{40,}'
        ],
        'database_connection_uri': [
            r'mongodb(?:\+srv)?://[a-zA-Z0-9_.:-]+@[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+',
            r'postgres(?:ql)?://[a-zA-Z0-9_.:-]+@[a-zA-Z0-9_.-]+:[0-9]+/[a-zA-Z0-9_.-]+',
            r'redis(?:s)?://[a-zA-Z0-9_.:-]+@[a-zA-Z0-9_.-]+:[0-9]+'
        ],
        's3_presigned_url': [
            r'https?://[a-zA-Z0-9.\-_]+\.s3[a-zA-Z0-9.\-_]*\.amazonaws\.com/[^"\'\s]+\?X-Amz-Algorithm=[^"\'\s]+'
        ],
        'cloudinary_credentials': [
            r'cloudinary://[0-9]+:[a-zA-Z0-9_-]+@[a-zA-Z0-9_-]+',
            r'https://res\.cloudinary\.com/[a-zA-Z0-9_-]+/(?:image|video)/upload/[^"\'\s]+'
        ],
        'weglot_api_key': [
            r'wg_[0-9a-zA-Z]{32,}'
        ],
        'aws_access_key': [
            r'AKIA[0-9A-Z]{16}'
        ],
        'google_api_key': [
            r'AIzaSy[0-9A-Za-z-_]{35}'
        ],
        'github_token': [
            r'ghp_[0-9a-zA-Z]{36}',
            r'gho_[0-9a-zA-Z]{36}',
            r'github_pat_[0-9a-zA-Z_]{82}'
        ],
        'jwt_token': [
            r'eyJhbGciOi[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+'
        ],
        'private_key': [
            r'-----BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY-----'
        ],
        'webhook_url': [
            r'https://discord(?:app)?\.com/api/webhooks/[0-9]+/[a-zA-Z0-9_-]+',
            r'https://hooks\.slack\.com/services/T[a-zA-Z0-9_]+/B[a-zA-Z0-9_]+/[a-zA-Z0-9_]+'
        ],
        'generic_api_key': [
            r'(?i)(?:api_key|apikey|secret_key|api_secret|access_token|auth_token|bearer_token)\s*[:=]\s*["\']([a-zA-Z0-9_\-]{16,64})["\']'
        ]
    }

    # Regex patterns for endpoint extraction
    PATTERNS_ENDPOINTS = [
        r'["\'](/(?:api|v1|v2|v3|rest|graphql|admin|user|auth|login|register|dashboard|upload|download|config|settings)/[a-zA-Z0-9_./\-\?%&=]*)["\']',
        r'["\'](https?://[a-zA-Z0-9_.\-]+/[a-zA-Z0-9_./\-\?%&=]*)["\']',
        r'(?:fetch|axios\.(?:get|post|put|delete|patch)|\$.(?:ajax|get|post))\s*\(\s*["\']([^"\']+)["\']'
    ]

    # Regex patterns for DOM XSS sinks & sources
    PATTERNS_DOM_XSS = [
        r'\.innerHTML\s*=',
        r'\.outerHTML\s*=',
        r'document\.write\s*\(',
        r'document\.writeln\s*\(',
        r'eval\s*\(',
        r'setTimeout\s*\(\s*["\'][^"\']+["\']',
        r'setInterval\s*\(\s*["\'][^"\']+["\']',
        r'location\.(?:href|hash|search)\s*='
    ]

    # Regex patterns for query parameters
    PATTERNS_PARAMS = [
        r'[?&]([a-zA-Z0-9_]+)=',
        r'params\s*:\s*\{([^}]+)\}',
        r'data\s*:\s*\{([^}]+)\}'
    ]

    async def run(self, context: ReconContext) -> ModuleResult:
        """Fetch, save, and deeply analyze all discovered JS files."""

        if not context.js_files:
            self.logger.info("No JavaScript files found to analyze.")
            return ModuleResult(success=False, error="No JS files", metadata={'skipped': True})

        # Determine JS Analysis directory
        target_dir = context.output_dir if context.output_dir else Path("output") / context.target
        js_analyse_dir = target_dir / "js_analyse"
        downloaded_js_dir = js_analyse_dir / "downloaded_js"
        downloaded_js_dir.mkdir(parents=True, exist_ok=True)

        js_urls = list(context.js_files)
        self.logger.info(f"⚡ JS Analyzer: Starting download & deep analysis of {len(js_urls)} JS files")

        # 1. Download JS files concurrently
        downloaded_files = await self._download_js_files(js_urls, downloaded_js_dir)
        self.logger.info(f"Downloaded {len(downloaded_files)}/{len(js_urls)} JS files into {downloaded_js_dir}")

        # 2. Analyze JS content
        findings = {
            'secrets': [],
            'endpoints': [],
            'parameters': [],
            'dom_xss_sinks': [],
            'downloaded_count': len(downloaded_files)
        }

        seen_secrets: Set[str] = set()
        seen_endpoints: Set[str] = set()
        seen_params: Set[str] = set()
        seen_xss: Set[str] = set()

        for url, local_path, content in downloaded_files:
            self._analyze_js_content(
                url, content, findings,
                seen_secrets, seen_endpoints, seen_params, seen_xss
            )

        # 3. Save findings to output directory
        self._save_js_findings(js_analyse_dir, findings)

        # Update context
        context.module_results['js_analysis'] = {
            'total_downloaded': len(downloaded_files),
            'total_secrets': len(findings['secrets']),
            'total_endpoints': len(findings['endpoints']),
            'total_params': len(findings['parameters']),
            'total_dom_xss': len(findings['dom_xss_sinks']),
        }

        self.logger.info(
            f"🎯 JS Analysis completed: {len(findings['secrets'])} secrets, "
            f"{len(findings['endpoints'])} endpoints, {len(findings['parameters'])} params, "
            f"{len(findings['dom_xss_sinks'])} DOM XSS sinks"
        )

        return ModuleResult(
            success=True,
            data=findings,
            metadata=context.module_results['js_analysis']
        )

    async def _download_js_files(self, js_urls: List[str], save_dir: Path) -> List[Tuple[str, Path, str]]:
        """Concurrently download JS files and save them to disk."""
        semaphore = asyncio.Semaphore(15)
        results = []

        async def fetch_one(url: str):
            async with semaphore:
                try:
                    # Generate safe local filename using hash
                    url_hash = hashlib.md5(url.encode('utf-8')).hexdigest()[:12]
                    parsed_path = urllib.parse.urlparse(url).path
                    base_name = Path(parsed_path).name
                    if not base_name or not base_name.endswith('.js'):
                        base_name = "script.js"

                    safe_filename = f"{url_hash}_{base_name}"
                    local_path = save_dir / safe_filename

                    # Use loop executor for async urllib fetch
                    loop = asyncio.get_event_loop()
                    content = await loop.run_in_executor(None, self._http_get_text, url)

                    if content and len(content.strip()) > 0:
                        with open(local_path, 'w', encoding='utf-8', errors='ignore') as f:
                            f.write(content)
                        return (url, local_path, content)

                except Exception as e:
                    self.logger.debug(f"Failed to download JS file {url}: {e}")
            return None

        tasks = [fetch_one(url) for url in js_urls]
        completed = await asyncio.gather(*tasks)

        for res in completed:
            if res is not None:
                results.append(res)

        return results

    @staticmethod
    def _http_get_text(url: str) -> Optional[str]:
        """Synchronous HTTP GET request helper for thread pool execution."""
        try:
            req = urllib.request.Request(
                url,
                headers={'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) ReconForge/2.0'}
            )
            with urllib.request.urlopen(req, timeout=10) as response:
                if response.status == 200:
                    return response.read().decode('utf-8', errors='ignore')
        except Exception:
            pass
        return None

    def _analyze_js_content(
        self,
        url: str,
        content: str,
        findings: Dict,
        seen_secrets: Set[str],
        seen_endpoints: Set[str],
        seen_params: Set[str],
        seen_xss: Set[str]
    ) -> None:
        """Perform deep pattern matching on JS file content."""

        # 1. Secret Detection
        for secret_type, patterns in self.PATTERNS_SECRETS.items():
            for pattern in patterns:
                matches = re.finditer(pattern, content, re.MULTILINE)
                for match in matches:
                    matched_text = match.group(0)
                    sig = f"{secret_type}:{matched_text}"
                    if sig not in seen_secrets:
                        seen_secrets.add(sig)
                        findings['secrets'].append({
                            'type': secret_type,
                            'match': matched_text,
                            'source_js': url
                        })

        # 2. Endpoint Extraction
        for pattern in self.PATTERNS_ENDPOINTS:
            matches = re.finditer(pattern, content)
            for match in matches:
                ep = match.group(1) if match.groups() else match.group(0)
                norm_ep = URLFilter.normalize_url(ep) if ep.startswith('http') else ep.strip()
                if norm_ep and len(norm_ep) > 2 and norm_ep not in seen_endpoints:
                    # Ignore common static extensions in endpoints
                    if not URLFilter.is_static_asset(norm_ep):
                        seen_endpoints.add(norm_ep)
                        findings['endpoints'].append({
                            'endpoint': norm_ep,
                            'source_js': url
                        })

        # 3. DOM XSS Sinks
        for pattern in self.PATTERNS_DOM_XSS:
            matches = re.finditer(pattern, content)
            for match in matches:
                matched_text = match.group(0)
                sig = f"{matched_text}:{url}"
                if sig not in seen_xss:
                    seen_xss.add(sig)
                    findings['dom_xss_sinks'].append({
                        'sink': matched_text,
                        'source_js': url
                    })

        # 4. Parameter Extraction
        for pattern in self.PATTERNS_PARAMS:
            matches = re.finditer(pattern, content)
            for match in matches:
                param = match.group(1) if match.groups() else match.group(0)
                # Clean up extracted parameter text
                param_name = param.strip().split(':')[0].strip('"\' ')
                if param_name and len(param_name) < 40 and re.match(r'^[a-zA-Z0-9_]+$', param_name):
                    if param_name not in seen_params:
                        seen_params.add(param_name)
                        findings['parameters'].append(param_name)

    def _save_js_findings(self, js_dir: Path, findings: Dict) -> None:
        """Save categorized JS findings into text and JSON files in js_analyse directory."""
        js_dir.mkdir(parents=True, exist_ok=True)

        # 1. secrets.txt
        secrets_file = js_dir / "secrets.txt"
        with open(secrets_file, 'w', encoding='utf-8') as f:
            for item in findings['secrets']:
                f.write(f"[{item['type'].upper()}] {item['match']} (Source: {item['source_js']})\n")

        # 2. endpoints.txt
        endpoints_file = js_dir / "endpoints.txt"
        with open(endpoints_file, 'w', encoding='utf-8') as f:
            for item in sorted(findings['endpoints'], key=lambda x: x['endpoint']):
                f.write(f"{item['endpoint']} (Source: {item['source_js']})\n")

        # 3. parameters.txt
        params_file = js_dir / "parameters.txt"
        with open(params_file, 'w', encoding='utf-8') as f:
            for param in sorted(findings['parameters']):
                f.write(f"{param}\n")

        # 4. dom_xss_sinks.txt
        xss_file = js_dir / "dom_xss_sinks.txt"
        with open(xss_file, 'w', encoding='utf-8') as f:
            for item in findings['dom_xss_sinks']:
                f.write(f"[{item['sink']}] Source: {item['source_js']}\n")

        # 5. js_analysis_summary.json
        summary_file = js_dir / "js_analysis_summary.json"
        with open(summary_file, 'w', encoding='utf-8') as f:
            json.dump({
                'statistics': {
                    'total_downloaded_js': findings['downloaded_count'],
                    'total_secrets_found': len(findings['secrets']),
                    'total_endpoints_found': len(findings['endpoints']),
                    'total_parameters_found': len(findings['parameters']),
                    'total_dom_xss_sinks_found': len(findings['dom_xss_sinks']),
                },
                'secrets': findings['secrets'],
                'endpoints': findings['endpoints'],
                'parameters': findings['parameters'],
                'dom_xss_sinks': findings['dom_xss_sinks']
            }, f, indent=2)
