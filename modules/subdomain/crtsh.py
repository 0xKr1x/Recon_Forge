"""crt.sh certificate transparency log module."""

import asyncio  # CRITICAL: Add this import
import aiohttp
import json
from typing import List
from ..base_module import BaseModule, ModuleResult
from core.context import ReconContext


class CrtshModule(BaseModule):
    """crt.sh module for discovering subdomains from certificate logs."""
    
    @property
    def dependencies(self) -> list:
        return []
    
    @property
    def output_keys(self) -> list:
        return ['subdomains']
    
    async def run(self, context: ReconContext) -> ModuleResult:
        """Query crt.sh for subdomains."""
        
        self.logger.info(f"Querying crt.sh for {context.target}")
        
        url = "https://crt.sh/json"
        params = {
            'q': f'%.{context.target}',
            'exclude': 'expired',
            'exclude_cons': 'no'
        }
        
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(url, params=params, timeout=30) as response:
                    if response.status != 200:
                        return ModuleResult(success=False, error=f"HTTP {response.status}")
                    
                    data = await response.json()
                    
                    # Extract unique subdomains
                    subdomains = set()
                    for entry in data:
                        name = entry.get('name_value', '')
                        if name:
                            # Handle multiple domains in one entry (split by newline)
                            for domain in name.split('\n'):
                                domain = domain.strip().lower()
                                if domain.endswith(f'.{context.target}') and domain != context.target:
                                    subdomains.add(domain)
                    
                    subdomains_list = list(subdomains)
                    if subdomains_list:
                        self.logger.info(f"Found {len(subdomains_list)} subdomains from crt.sh")
                    else:
                        self.logger.debug(f"No subdomains found from crt.sh for {context.target}")
                    
                    return ModuleResult(
                        success=True,
                        data={'subdomains': subdomains_list},
                        metadata={'source': 'crtsh', 'count': len(subdomains_list)}
                    )
                    
        except asyncio.TimeoutError:
            self.logger.error(f"crt.sh query timeout for {context.target}")
            return ModuleResult(success=False, error="Timeout")
        except Exception as e:
            self.logger.error(f"crt.sh query failed: {e}")
            return ModuleResult(success=False, error=str(e))
    
    def update_context(self, context: ReconContext, result: ModuleResult) -> None:
        if result.success and result.data:
            context.add_subdomains('crtsh', result.data['subdomains'])