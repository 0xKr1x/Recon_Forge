"""Subfinder module for subdomain enumeration."""

import json
from typing import List
from ..base_module import BaseModule, ModuleResult
from core.context import ReconContext


class SubfinderModule(BaseModule):
    """Subfinder module for discovering subdomains."""
    
    @property
    def dependencies(self) -> list:
        return []  # No dependencies
    
    @property
    def output_keys(self) -> list:
        return ['subdomains']
    
    async def run(self, context: ReconContext) -> ModuleResult:
        """Run subfinder to discover subdomains."""
        
        self.logger.info(f"Running subfinder on {context.target}")
        
        # Build subfinder command
        args = [
            '-d', context.target,
            '-silent',
            '-all',  # Include all sources
            '-recursive' if self.config.get('recursive', True) else '',
            '-t', str(self.config.get('threads', 100)),
            '-timeout', str(self.config.get('timeout', 300))
        ]
        # Remove empty strings
        args = [arg for arg in args if arg]
        
        try:
            stdout, stderr, returncode = await self.executor.run_tool(
                'subfinder',
                args,
                timeout=self.config.get('timeout', 300)
            )
            
            if returncode != 0 and stderr:
                self.logger.error(f"Subfinder error: {stderr}")
                return ModuleResult(success=False, error=stderr)
            
            # Parse output
            subdomains = [line.strip() for line in stdout.splitlines() if line.strip()]
            
            self.logger.info(f"Found {len(subdomains)} subdomains with subfinder")
            
            return ModuleResult(
                success=True,
                data={'subdomains': subdomains},
                metadata={'source': 'subfinder', 'count': len(subdomains)}
            )
            
        except FileNotFoundError:
            self.logger.warning("Subfinder not found in PATH, skipping")
            return ModuleResult(success=False, error="Subfinder not found")
        except Exception as e:
            self.logger.error(f"Subfinder execution failed: {e}")
            return ModuleResult(success=False, error=str(e))
    
    def update_context(self, context: ReconContext, result: ModuleResult) -> None:
        """Update context with discovered subdomains."""
        if result.success and result.data:
            context.add_subdomains('subfinder', result.data['subdomains'])