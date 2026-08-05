"""KXSS module for detecting reflective XSS vulnerabilities with pattern clustering and batching."""

import asyncio
import time
import os
import tempfile
from typing import List, Dict, Set
from ..base_module import BaseModule, ModuleResult
from core.context import ReconContext
from utils.url_filter import URLFilter


class KXSSModule(BaseModule):
    """KXSS module for detecting reflective XSS vulnerabilities."""
    
    @property
    def dependencies(self) -> list:
        return ['gf_patterns']
    
    @property
    def output_keys(self) -> list:
        return ['kxss_findings']
    
    async def run(self, context: ReconContext) -> ModuleResult:
        """Run kxss on clustered XSS candidates to find reflective XSS efficiently."""
        
        # Get XSS candidates from GF patterns or context URLs with params
        raw_xss_candidates = []
        
        if 'gf_findings' in context.module_results:
            gf_data = context.module_results['gf_findings']
            
            if isinstance(gf_data, dict):
                if 'data' in gf_data and isinstance(gf_data['data'], dict):
                    findings = gf_data['data'].get('findings', {})
                    if 'xss' in findings:
                        raw_xss_candidates = findings['xss']
                elif 'findings' in gf_data:
                    findings = gf_data['findings']
                    if 'xss' in findings:
                        raw_xss_candidates = findings['xss']
                elif 'xss' in gf_data:
                    raw_xss_candidates = gf_data['xss']
        
        # Fallback to URLs with query parameters if GF found nothing
        if not raw_xss_candidates and context.urls:
            raw_xss_candidates = [u for u in context.urls if '?' in u and '=' in u]

        if not raw_xss_candidates:
            self.logger.warning("No XSS candidates found to test with kxss")
            return ModuleResult(success=False, error="No XSS candidates", metadata={'skipped': True})
        
        # Extract and normalize URLs
        candidate_urls = []
        for candidate in raw_xss_candidates:
            if isinstance(candidate, dict):
                url = candidate.get('url', '')
            else:
                url = str(candidate)
            
            norm_url = URLFilter.normalize_url(url)
            if norm_url and '?' in norm_url and '=' in norm_url:
                if not URLFilter.is_static_asset(norm_url) and not URLFilter.is_third_party_noise(norm_url):
                    candidate_urls.append(norm_url)
        
        total_raw = len(candidate_urls)
        
        # Apply structural parameter pattern clustering to prevent testing thousands of identical URLs
        # Keep at most 2 representative samples per parameter structure
        clustered_urls = URLFilter.cluster_and_deduplicate_urls(candidate_urls, max_samples_per_pattern=2)
        
        # Limit total URLs to test with KXSS (cap at 2,000 max for fast execution)
        max_limit = self.config.get('max_urls', 2000)
        final_urls = clustered_urls[:max_limit]
        
        self.logger.info(
            f"🔍 KXSS: Reduced {total_raw} raw URLs → {len(clustered_urls)} clustered pattern URLs "
            f"(Testing top {len(final_urls)} targets)"
        )
        
        if not final_urls:
            return ModuleResult(success=False, error="No valid XSS target URLs after filtering", metadata={'skipped': True})

        all_output = []
        confirmed_reflections = []
        batch_size = self.config.get('batch_size', 500)
        batch_timeout = self.config.get('batch_timeout', 60)

        # Process in batched chunks to prevent hanging or timeouts
        start_time = time.time()
        for i in range(0, len(final_urls), batch_size):
            batch = final_urls[i:i + batch_size]
            batch_num = (i // batch_size) + 1
            total_batches = (len(final_urls) + batch_size - 1) // batch_size
            
            self.logger.info(f"⚡ KXSS Batch {batch_num}/{total_batches}: Testing {len(batch)} URLs")

            # Write batch URLs to temp file
            temp_file = tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.txt')
            temp_file.write('\n'.join(batch))
            temp_file.close()

            try:
                cmd = f'cat {temp_file.name} | kxss'
                process = await asyncio.create_subprocess_shell(
                    cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE
                )

                try:
                    stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=batch_timeout)
                    
                    if process.returncode == 0 and stdout:
                        output_lines = [line.strip() for line in stdout.decode('utf-8', errors='ignore').split('\n') if line.strip()]
                        all_output.extend(output_lines)

                        for line in output_lines:
                            if 'reflected and allows' in line.lower() or 'reflected' in line.lower():
                                confirmed_reflections.append(line)
                                self.logger.info(f"   🎯 Confirmed XSS: {line[:120]}")

                except asyncio.TimeoutError:
                    self.logger.warning(f"⚠️ KXSS Batch {batch_num} timed out after {batch_timeout}s, killing batch process and continuing...")
                    try:
                        process.kill()
                        await process.wait()
                    except Exception:
                        pass

            except FileNotFoundError:
                self.logger.error("kxss not found in PATH")
                self.logger.info("Install: go install github.com/tomnomnom/hacks/kxss@latest")
                break
            except Exception as e:
                self.logger.error(f"KXSS batch error: {e}")
            finally:
                if os.path.exists(temp_file.name):
                    try:
                        os.unlink(temp_file.name)
                    except Exception:
                        pass

        elapsed = time.time() - start_time
        self.logger.info(
            f"✅ KXSS execution complete in {elapsed:.2f}s: "
            f"{len(confirmed_reflections)} confirmed reflective XSS found out of {len(final_urls)} tested."
        )

        return ModuleResult(
            success=True,
            data={
                'raw_output': all_output,
                'confirmed_reflections': confirmed_reflections,
                'statistics': {
                    'total_raw_candidates': total_raw,
                    'total_clustered_tested': len(final_urls),
                    'total_findings': len(all_output),
                    'confirmed_reflective': len(confirmed_reflections)
                }
            },
            metadata={
                'source': 'kxss',
                'total_findings': len(all_output),
                'confirmed_reflective': len(confirmed_reflections)
            }
        )
    
    def update_context(self, context: ReconContext, result: ModuleResult) -> None:
        """Update context with KXSS findings."""
        if result.success and result.data:
            context.module_results['kxss_findings'] = result.data
            
            for finding in result.data.get('confirmed_reflections', []):
                context.add_vulnerability(
                    vuln_type="REFLECTED_XSS",
                    location=finding,
                    evidence="Parameter reflects special characters (\", ', <, >)",
                    severity="high"
                )