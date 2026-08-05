"""GAU (GetAllUrls) module for discovering URLs from various sources."""

import asyncio
import tempfile
import os
from typing import List, Set
from ..base_module import BaseModule, ModuleResult
from core.context import ReconContext


class GAUModule(BaseModule):
    """GAU module for discovering URLs from AlienVault, Wayback, etc."""
    
    @property
    def dependencies(self) -> list:
        return ['deduplicator']
    
    @property
    def output_keys(self) -> list:
        return ['urls', 'js_files']
    
    async def run(self, context: ReconContext) -> ModuleResult:
        """Run gau on all subdomains."""
        
        target_set = set()
        if context.subdomains:
            target_set.update([s for s in context.subdomains if not s.startswith('*')])
        if context.alive_domains:
            target_set.update(context.alive_domains)
        if not target_set and context.target:
            target_set.add(context.target)
        
        valid_domains = sorted(list(target_set))
        
        if not valid_domains:
            self.logger.warning("No valid target domains to query for GAU")
            return ModuleResult(success=False, error="No valid domains", metadata={'skipped': True})

        self.logger.info(f"🌐 GAU: Fetching URLs for {len(valid_domains)} target domains/subdomains")
        
        # Create content for stdin (one domain per line)
        domains_content = '\n'.join(valid_domains)
        
        url_count = 0
        js_count = 0
        
        # Check if gau is installed
        try:
            test_process = await asyncio.create_subprocess_exec(
                'gau', '-version',
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            await test_process.communicate()
        except FileNotFoundError:
            self.logger.warning("gau not found in PATH")
            self.logger.info("Install gau: go install github.com/lc/gau/v2/cmd/gau@latest")
            return ModuleResult(success=False, error="gau not found", metadata={'skipped': True})
        
        try:
            import re
            # Run gau with all providers (wayback, otx, commoncrawl, urlscan)
            process = await asyncio.create_subprocess_exec(
                'gau', '--providers', 'wayback,otx,commoncrawl,urlscan',
                '--threads', str(self.config.get('threads', 20)),
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            
            # Send domains via stdin
            process.stdin.write(domains_content.encode())
            process.stdin.close()
            
            batch = []
            
            async for line in process.stdout:
                url = line.decode('utf-8', errors='ignore').strip()
                if url and url.startswith('http'):
                    url_count += 1
                    url_lower = url.lower()
                    if re.search(r'\.(js|jsdbx|jsx|ts|tsx|min\.js)(\?|#|$)', url_lower) or '.js' in url_lower:
                        js_count += 1
                    batch.append(url)
                    if len(batch) >= 1000:
                        context.add_urls(batch)
                        batch = []
                        
            if batch:
                context.add_urls(batch)
                
            await process.wait()
            
            if process.returncode == 0 or url_count > 0:
                self.logger.info(f"✅ GAU completed: {url_count} URLs, {js_count} JS files")

            else:
                stderr = await process.stderr.read()
                stderr_msg = stderr.decode()[:200]
                self.logger.warning(f"GAU error/empty: {stderr_msg}")
            
        except Exception as e:
            self.logger.error(f"GAU failed: {e}")
        
        return ModuleResult(
            success=True,
            data={
                'urls': [],
                'js_files': []
            },
            metadata={
                'source': 'gau',
                'total_urls': url_count,
                'total_js': js_count
            }
        )
    
    def update_context(self, context: ReconContext, result: ModuleResult) -> None:
        """Update context with discovered URLs and JS files."""
        pass # Streaming already updated context