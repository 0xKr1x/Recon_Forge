"""Assetfinder module for subdomain enumeration."""

from ..base_module import BaseModule, ModuleResult
from core.context import ReconContext


class AssetfinderModule(BaseModule):
    """Assetfinder module for discovering subdomains."""
    
    @property
    def dependencies(self) -> list:
        return []
    
    @property
    def output_keys(self) -> list:
        return ['subdomains']
    
    async def run(self, context: ReconContext) -> ModuleResult:
        """Run assetfinder to discover subdomains."""
        
        self.logger.info(f"Running assetfinder on {context.target}")
        
        args = ['--subs-only', context.target]
        
        try:
            stdout, stderr, returncode = await self.executor.run_tool(
                'assetfinder',
                args,
                timeout=120
            )
            
            if returncode != 0:
                return ModuleResult(success=False, error=stderr)
            
            subdomains = [line.strip() for line in stdout.splitlines() if line.strip()]
            
            self.logger.info(f"Found {len(subdomains)} subdomains with assetfinder")
            
            return ModuleResult(
                success=True,
                data={'subdomains': subdomains},
                metadata={'source': 'assetfinder', 'count': len(subdomains)}
            )
            
        except FileNotFoundError:
            self.logger.warning("Assetfinder not found in PATH, skipping")
            return ModuleResult(success=False, error="Assetfinder not found")
        except Exception as e:
            self.logger.error(f"Assetfinder execution failed: {e}")
            return ModuleResult(success=False, error=str(e))
    
    def update_context(self, context: ReconContext, result: ModuleResult) -> None:
        if result.success and result.data:
            context.add_subdomains('assetfinder', result.data['subdomains'])