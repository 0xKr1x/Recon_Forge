"""Deduplication module for removing duplicate entries."""

from ..base_module import BaseModule, ModuleResult
from core.context import ReconContext
from utils.url_filter import URLFilter



class DeduplicatorModule(BaseModule):
    """Module to deduplicate all collected data."""
    
    @property
    def dependencies(self) -> list:
        return []
    
    @property
    def output_keys(self) -> list:
        return ['subdomains', 'urls', 'js_files']
    
    async def run(self, context: ReconContext) -> ModuleResult:
        """Deduplicate and normalize all data in the context."""
        
        self.logger.info("Deduplicating and normalizing collected data")
        
        before_subdomains = len(context.subdomains)
        before_urls = len(context.urls)
        before_js = len(context.js_files)
        
        # Subdomains normalization
        context.subdomains = {s.strip().lower() for s in context.subdomains if s and s.strip()}
        
        # URLs normalization
        normalized_urls = set()
        for u in context.urls:
            norm = URLFilter.normalize_url(u)
            if norm:
                normalized_urls.add(norm)
        context.urls = normalized_urls
        
        # JS files normalization
        normalized_js = set()
        for j in context.js_files:
            norm = URLFilter.normalize_url(j)
            if norm:
                normalized_js.add(norm)
        context.js_files = normalized_js
        
        self.logger.info(f"Deduplication complete: subdomains {before_subdomains} → {len(context.subdomains)}, "
                        f"urls {before_urls} → {len(context.urls)}, "
                        f"js {before_js} → {len(context.js_files)}")
        
        return ModuleResult(
            success=True,
            metadata={
                'subdomains_before': before_subdomains,
                'subdomains_after': len(context.subdomains),
                'urls_before': before_urls,
                'urls_after': len(context.urls),
                'js_before': before_js,
                'js_after': len(context.js_files)
            }
        )