"""HTTP probing module using httpx."""

import asyncio  # Add missing import
import tempfile
import os
import json
from ..base_module import BaseModule, ModuleResult
from core.context import ReconContext


class HttpxModule(BaseModule):
    """HTTP probing module for checking alive web services."""
    
    @property
    def dependencies(self) -> list:
        return ['dnsx']
    
    @property
    def output_keys(self) -> list:
        return ['http_services', 'urls']
    
    async def run(self, context: ReconContext) -> ModuleResult:
        """Probe HTTP services using httpx."""
        
        # Target domains selection with fallback
        target_domains = list(context.alive_domains) if context.alive_domains else [s for s in context.subdomains if not s.startswith('*.')]
        if not target_domains:
            target_domains = [context.target]
        
        self.logger.info(f"Probing {len(target_domains)} domains with httpx")
        
        # Create temporary file with domains
        with tempfile.NamedTemporaryFile(mode='w', delete=False) as f:
            f.write('\n'.join(target_domains))
            temp_file = f.name

        
        try:
            args = [
                '-l', temp_file,
                '-status-code',
                '-title',
                '-content-length',
                '-response-time',
                '-follow-redirects',
                '-threads', str(self.config.get('threads', 50)),
                '-timeout', str(self.config.get('timeout', 5))  # Reduced timeout
            ]
            
            # Add JSON output for easier parsing
            args.extend(['-json'])
            
            stdout, stderr, returncode = await self.executor.run_tool(
                'httpx',
                args,
                timeout=self.config.get('timeout', 60)
            )
            
            if returncode != 0 and stderr:
                self.logger.error(f"HTTPx error: {stderr}")
                return ModuleResult(success=False, error=stderr)
            
            # Parse JSON output
            http_services = {}
            urls = set()
            
            for line in stdout.splitlines():
                if not line.strip():
                    continue
                
                try:
                    data = json.loads(line)
                    url = data.get('url', '')
                    if url:
                        urls.add(url)
                        http_services[url] = {
                            'status_code': data.get('status_code'),
                            'title': data.get('title'),
                            'content_length': data.get('content_length'),
                            'response_time': data.get('response_time')
                        }
                except json.JSONDecodeError:
                    # Fallback for non-JSON output
                    if line.strip():
                        urls.add(line.strip())
            
            self.logger.info(f"Found {len(urls)} live URLs for {context.target}")
            
            return ModuleResult(
                success=True,
                data={
                    'http_services': http_services,
                    'urls': list(urls)
                },
                metadata={
                    'total_live': len(urls),
                    'total_services': len(http_services)
                }
            )
            
        except FileNotFoundError:
            self.logger.warning("httpx not found in PATH, skipping HTTP probing")
            return ModuleResult(success=False, error="httpx not found")
        except asyncio.TimeoutError:
            self.logger.error(f"HTTPx timed out for {context.target}")
            return ModuleResult(success=False, error="Timeout")
        except Exception as e:
            self.logger.error(f"HTTPx execution failed: {e}")
            return ModuleResult(success=False, error=str(e))
        finally:
            if os.path.exists(temp_file):
                os.unlink(temp_file)
    
    def update_context(self, context: ReconContext, result: ModuleResult) -> None:
        if result.success and result.data:
            context.http_services.update(result.data['http_services'])
            context.add_urls(result.data['urls'])