"""DNS resolution module using dnsx."""

import asyncio
import tempfile
import os
from ..base_module import BaseModule, ModuleResult
from core.context import ReconContext


class DnsxModule(BaseModule):
    """DNS resolution module for resolving subdomains to IP addresses."""
    
    @property
    def dependencies(self) -> list:
        return ['deduplicator']
    
    @property
    def output_keys(self) -> list:
        return ['resolved_ips', 'alive_domains']
    
    async def run(self, context: ReconContext) -> ModuleResult:
        """Resolve subdomains using dnsx."""
        
        if not context.subdomains:
            self.logger.warning("No subdomains to resolve")
            return ModuleResult(success=False, error="No subdomains", metadata={'skipped': True})
        
        self.logger.info(f"Resolving {len(context.subdomains)} subdomains with dnsx")
        
        # Filter out wildcard domains
        valid_subdomains = [s for s in context.subdomains if not s.startswith('*.')]
        
        if not valid_subdomains:
            self.logger.warning("No valid subdomains to resolve (all wildcards)")
            return ModuleResult(success=False, error="No valid subdomains", metadata={'skipped': True})
        
        # Create temporary file with subdomains
        with tempfile.NamedTemporaryFile(mode='w', delete=False) as f:
            f.write('\n'.join(valid_subdomains))
            temp_file = f.name
        
        try:
            args = [
                '-l', temp_file,
                '-a',  # Get A records
                '-json',  # JSON output for reliable parsing
                '-silent',
                '-t', str(self.config.get('threads', 100)),
                '-retry', str(self.config.get('retries', 1))
            ]
            
            stdout, stderr, returncode = await self.executor.run_tool(
                'dnsx',
                args,
                timeout=self.config.get('timeout', 120)
            )
            
            if returncode != 0 and stderr and not stdout:
                self.logger.error(f"DNSx error: {stderr}")
                return ModuleResult(success=False, error=stderr)
            
            # Parse JSON or fallback line output
            resolved = {}
            alive_domains = set()
            
            for line in stdout.splitlines():
                line_str = line.strip()
                if not line_str:
                    continue
                
                try:
                    import json
                    data = json.loads(line_str)
                    host = data.get('host', '').strip()
                    ips = data.get('a', [])
                    if host:
                        resolved[host] = ips
                        if ips:
                            alive_domains.add(host)
                except Exception:
                    # Fallback for plain text output (domain [ip1, ip2] or domain)
                    parts = line_str.split()
                    if parts:
                        domain = parts[0]
                        ips = parts[1:] if len(parts) > 1 else []
                        resolved[domain] = ips
                        alive_domains.add(domain)
            
            self.logger.info(f"Resolved {len(resolved)} domains, {len(alive_domains)} have active A records")

            
            return ModuleResult(
                success=True,
                data={
                    'resolved_ips': resolved,
                    'alive_domains': list(alive_domains)
                },
                metadata={
                    'total_resolved': len(resolved),
                    'alive_count': len(alive_domains)
                }
            )
            
        except FileNotFoundError:
            self.logger.warning("dnsx not found in PATH, skipping DNS resolution")
            return ModuleResult(success=False, error="dnsx not found")
        except Exception as e:
            self.logger.error(f"DNSx execution failed: {e}")
            return ModuleResult(success=False, error=str(e))
        finally:
            if os.path.exists(temp_file):
                os.unlink(temp_file)
    
    def update_context(self, context: ReconContext, result: ModuleResult) -> None:
        if result.success and result.data:
            context.resolved_ips.update(result.data['resolved_ips'])
            context.alive_domains.update(result.data['alive_domains'])