"""Shared context for passing data between modules."""

from typing import Dict, List, Set, Any, Optional
from dataclasses import dataclass, field
from datetime import datetime
from collections import defaultdict
from pathlib import Path
import json
import threading

from utils.url_filter import URLFilter



@dataclass
class ReconContext:
    """Central context object for storing all reconnaissance data with real-time disk persistence."""
    
    # Target information
    target: str = ""
    timestamp: datetime = field(default_factory=datetime.now)
    output_dir: Optional[Path] = None
    
    # Subdomain enumeration results
    subdomains: Set[str] = field(default_factory=set)
    subdomain_sources: Dict[str, Set[str]] = field(default_factory=dict)
    
    # DNS resolution results
    resolved_ips: Dict[str, List[str]] = field(default_factory=dict)
    alive_domains: Set[str] = field(default_factory=set)
    
    # HTTP probing results
    http_services: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    
    # URL discovery
    urls: Set[str] = field(default_factory=set)
    js_files: Set[str] = field(default_factory=set)
    endpoints: Set[str] = field(default_factory=set)
    
    # Parameters
    params: Set[str] = field(default_factory=set)
    param_locations: Dict[str, Set[str]] = field(default_factory=lambda: defaultdict(set))
    
    # Vulnerabilities
    vulnerabilities: List[Dict[str, Any]] = field(default_factory=list)
    
    # Module metadata
    module_results: Dict[str, Any] = field(default_factory=dict)
    errors: List[Dict[str, str]] = field(default_factory=list)

    # Internal tracking for real-time streaming persistence
    _written_items: Dict[str, Set[str]] = field(default_factory=lambda: defaultdict(set))
    _lock: threading.Lock = field(default_factory=threading.Lock)
    
    def add_subdomains(self, source: str, subdomains: List[str]) -> None:
        """Add subdomains from a specific source and append to disk if output_dir is configured."""
        clean_subdomains = [s.strip().lower() for s in subdomains if s and s.strip()]
        self.subdomains.update(clean_subdomains)
        if source not in self.subdomain_sources:
            self.subdomain_sources[source] = set()
        self.subdomain_sources[source].update(clean_subdomains)
        self.append_to_disk('subdomains.txt', clean_subdomains)
    
    def add_urls(self, urls: List[str]) -> None:
        """Add discovered URLs (normalized) and append to disk."""
        import re
        normalized_urls = []
        js_urls = []
        for u in urls:
            norm = URLFilter.normalize_url(u)
            if norm:
                normalized_urls.append(norm)
                norm_lower = norm.lower()
                if re.search(r'\.(js|jsdbx|jsx|ts|tsx|min\.js)(\?|#|$)', norm_lower) or '.js' in norm_lower:
                    js_urls.append(norm)
        
        self.urls.update(normalized_urls)
        self.append_to_disk('allurls.txt', normalized_urls)
        if js_urls:
            self.add_js_files(js_urls)

    
    def add_js_files(self, js_files: List[str]) -> None:
        """Add discovered JavaScript files and append to disk."""
        normalized_js = [URLFilter.normalize_url(j) for j in js_files if URLFilter.normalize_url(j)]
        self.js_files.update(normalized_js)
        self.append_to_disk('js.txt', normalized_js)

    
    def add_params(self, params: List[str], source_url: str = "") -> None:
        """Add discovered parameters and append to disk."""
        clean_params = [p.strip() for p in params if p and p.strip()]
        self.params.update(clean_params)
        if source_url:
            self.param_locations[source_url].update(clean_params)
        self.append_to_disk('params.txt', clean_params)
    
    def add_vulnerability(self, vuln_type: str, location: str, 
                         evidence: str, severity: str = "medium") -> None:
        """Add a discovered vulnerability."""
        self.vulnerabilities.append({
            "type": vuln_type,
            "location": location,
            "evidence": evidence,
            "severity": severity,
            "timestamp": datetime.now().isoformat()
        })
    
    def append_to_disk(self, filename: str, items: List[str]) -> None:
        """Append new items directly to an output file in runtime without duplicate lines."""
        if not self.output_dir or not items:
            return
        
        with self._lock:
            self.output_dir.mkdir(parents=True, exist_ok=True)
            already_written = self._written_items[filename]
            new_items = [item for item in items if item not in already_written]
            
            if not new_items:
                return
            
            already_written.update(new_items)
            filepath = self.output_dir / filename
            with open(filepath, 'a', encoding='utf-8') as f:
                for item in new_items:
                    f.write(f"{item}\n")
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert context to dictionary for JSON serialization."""
        return {
            "target": self.target,
            "timestamp": self.timestamp.isoformat(),
            "subdomains": list(self.subdomains),
            "subdomain_sources": {k: list(v) for k, v in self.subdomain_sources.items()},
            "alive_domains": list(self.alive_domains),
            "urls": list(self.urls),
            "js_files": list(self.js_files),
            "params": list(self.params),
            "vulnerabilities": self.vulnerabilities,
            "statistics": self.get_statistics()
        }
    
    def get_statistics(self) -> Dict[str, int]:
        """Get statistics about discovered data."""
        return {
            "total_subdomains": len(self.subdomains),
            "alive_domains": len(self.alive_domains),
            "total_urls": len(self.urls),
            "js_files": len(self.js_files),
            "unique_params": len(self.params),
            "vulnerabilities": len(self.vulnerabilities)
        }
    
    def merge(self, other: 'ReconContext') -> None:
        """Merge another context into this one."""
        self.subdomains.update(other.subdomains)
        self.urls.update(other.urls)
        self.js_files.update(other.js_files)
        self.params.update(other.params)
        self.vulnerabilities.extend(other.vulnerabilities)
        self.module_results.update(other.module_results)