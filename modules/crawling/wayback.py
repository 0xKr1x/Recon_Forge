"""Wayback Machine module using waybackurls tool with proper stdin input."""

import asyncio
import tempfile
import os
from typing import List, Set
from ..base_module import BaseModule, ModuleResult
from core.context import ReconContext


class WaybackModule(BaseModule):
    """Wayback Machine module using waybackurls tool."""
    
    @property
    def dependencies(self) -> list:
        return ['deduplicator']
    
    @property
    def output_keys(self) -> list:
        return ['urls', 'js_files']
    
    async def run(self, context: ReconContext) -> ModuleResult:
        """Query Wayback Machine using waybackurls with stdin input."""
        
        target_set = set()
        if context.subdomains:
            target_set.update([s for s in context.subdomains if not s.startswith('*')])
        if context.alive_domains:
            target_set.update(context.alive_domains)
        if not target_set and context.target:
            target_set.add(context.target)
        
        valid_domains = sorted(list(target_set))
        
        if not valid_domains:
            self.logger.warning("No valid target domains to query for wayback")
            return ModuleResult(success=False, error="No valid domains", metadata={'skipped': True})

        self.logger.info(f"🔍 Wayback Machine: Querying {len(valid_domains)} target domains/subdomains")
        
        # Create content for stdin (one domain per line)
        domains_content = '\n'.join(valid_domains)
        
        url_count = 0
        js_count = 0
        
        # Check if waybackurls is installed
        try:
            test_process = await asyncio.create_subprocess_exec(
                'waybackurls', '-h',
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            await test_process.communicate()
        except FileNotFoundError:
            self.logger.error("waybackurls not found in PATH")
            self.logger.info("Install: go install github.com/tomnomnom/waybackurls@latest")
            return ModuleResult(success=False, error="waybackurls not found", metadata={'skipped': True})
        
        try:
            import re
            # Run waybackurls with stdin input (echo "domain" | waybackurls)
            process = await asyncio.create_subprocess_exec(
                'waybackurls',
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
                self.logger.info(f"✅ Wayback Machine completed: {url_count} URLs, {js_count} JS files")

            else:
                stderr = await process.stderr.read()
                stderr_msg = stderr.decode()[:200]
                self.logger.warning(f"Waybackurls error/empty: {stderr_msg}")
            
        except Exception as e:
            self.logger.error(f"Waybackurls failed: {e}")
        
        return ModuleResult(
            success=True,
            data={
                'urls': [],
                'js_files': []
            },
            metadata={
                'source': 'waybackurls',
                'total_urls': url_count,
                'total_js': js_count
            }
        )
    
    def update_context(self, context: ReconContext, result: ModuleResult) -> None:
        """Update context with discovered URLs and JS files."""
        pass # Streaming already updated context