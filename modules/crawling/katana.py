"""Katana crawling module for active web crawling - Thorough version."""

import asyncio
import tempfile
import os
from typing import List, Set
from ..base_module import BaseModule, ModuleResult
from core.context import ReconContext


class KatanaModule(BaseModule):
    """Katana module for active crawling of web applications."""
    
    @property
    def dependencies(self) -> list:
        return ['httpx']
    
    @property
    def output_keys(self) -> list:
        return ['urls', 'js_files', 'endpoints']
    
    async def run(self, context: ReconContext) -> ModuleResult:
        """Run Katana crawler on alive domains."""
        
        # Collect all subdomains, alive domains, and main target for thorough crawling
        target_set = set()
        if context.subdomains:
            target_set.update([s for s in context.subdomains if not s.startswith('*')])
        if context.alive_domains:
            target_set.update(context.alive_domains)
        if not target_set and context.target:
            target_set.add(context.target)
        
        target_domains = sorted(list(target_set))
        
        self.logger.info(f"🕷️ Katana: Starting thorough crawl on {len(target_domains)} domains")
        
        url_count = 0
        js_count = 0
        
        # Create temp file with all domains (with protocols)
        with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.txt') as f:
            for domain in target_domains:
                clean_d = domain.strip()
                if clean_d.startswith(('http://', 'https://')):
                    f.write(f"{clean_d}\n")
                else:
                    f.write(f"https://{clean_d}\n")
                    f.write(f"http://{clean_d}\n")
            temp_file = f.name

        try:
            # Run katana with maximum discovery settings (-d 5 -jc -kf all -aff)
            args = [
                'katana',
                '-list', temp_file,
                '-silent',
                '-d', str(self.config.get('depth', 5)),
                '-c', str(self.config.get('concurrency', 30)),
                '-ct', '15',
                '-kf', 'all',
                '-aff',
                '-jc'
            ]

            
            self.logger.debug(f"Running Katana command: {' '.join(args)}")
            
            process = await asyncio.create_subprocess_exec(
                *args,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            
            batch = []
            
            async for line in process.stdout:
                url = line.decode('utf-8', errors='ignore').strip()
                if url and url.startswith('http'):
                    url_count += 1
                    url_lower = url.lower()
                    import re
                    if re.search(r'\.(js|jsdbx|jsx|ts|tsx|min\.js)(\?|#|$)', url_lower) or '.js' in url_lower:
                        js_count += 1
                    batch.append(url)
                    if len(batch) >= 1000:
                        context.add_urls(batch)
                        batch = []
            
            if batch:
                context.add_urls(batch)
                
            await process.wait()
            
            self.logger.info(f"✅ Katana completed: {url_count} URLs, {js_count} JS files found")


            
        except FileNotFoundError:
            self.logger.warning("Katana not found in PATH, skipping crawl")
            self.logger.info("Install: go install -v github.com/projectdiscovery/katana/cmd/katana@latest")
            return ModuleResult(success=False, error="katana not found")
        except Exception as e:
            self.logger.error(f"Katana failed: {e}")
        finally:
            if os.path.exists(temp_file):
                os.unlink(temp_file)
        
        return ModuleResult(
            success=True,
            data={
                'urls': [], # URLs are in context now
                'js_files': [],
                'endpoints': []
            },
            metadata={
                'source': 'katana',
                'total_urls': url_count,
                'total_js': js_count
            }
        )
    
    def update_context(self, context: ReconContext, result: ModuleResult) -> None:
        """Update context with discovered URLs and endpoints."""
        pass # Streaming already updated context