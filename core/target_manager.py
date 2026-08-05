"""Target management for single or multiple wildcard domains."""

from typing import List, Set, Optional, Dict, Tuple
from pathlib import Path
import re
from dataclasses import dataclass
from .logger import setup_logger


@dataclass
class Target:
    """Represents a target domain with validation."""
    
    domain: str
    original: str
    is_valid: bool = True
    validation_error: Optional[str] = None
    is_wildcard: bool = False  # NEW: Track if this is a wildcard target
    
    def __hash__(self):
        return hash(self.domain)
    
    def __eq__(self, other):
        return self.domain == other.domain


class TargetManager:
    """Manages targets from file or single input."""
    
    def __init__(self):
        self.logger = setup_logger("target_manager")
        self.targets: List[Target] = []
    
    def load_targets(self, source: str) -> List[Target]:
        """
        Load targets from a file or single domain.
        
        Args:
            source: Either a domain string or path to a file
            
        Returns:
            List of validated Target objects
        """
        
        source_path = Path(source)
        
        # Check if source is a file
        if source_path.exists() and source_path.is_file():
            return self._load_from_file(source_path)
        else:
            # Treat as single domain
            return self._load_from_string(source)
    
    def _load_from_file(self, filepath: Path) -> List[Target]:
        """Load targets from a text file (one domain per line)."""
        
        self.logger.info(f"Loading targets from file: {filepath}")
        
        targets = []
        
        try:
            with open(filepath, 'r') as f:
                for line_num, line in enumerate(f, 1):
                    line = line.strip()
                    
                    # Skip empty lines and comments
                    if not line or line.startswith('#'):
                        continue
                    
                    # Handle wildcard domains (e.g., *.example.com)
                    is_wildcard = line.startswith('*.')
                    domain = self._normalize_domain(line)
                    target = self._validate_target(domain, line, is_wildcard)
                    
                    if target.is_valid:
                        targets.append(target)
                        self.logger.debug(f"Loaded target: {target.domain} (wildcard: {target.is_wildcard})")
                    else:
                        self.logger.warning(f"Invalid target at line {line_num}: {line} - {target.validation_error}")
            
            self.logger.info(f"Successfully loaded {len(targets)} valid targets from {filepath}")
            
        except Exception as e:
            self.logger.error(f"Failed to load targets from {filepath}: {e}")
            raise
        
        return targets
    
    def _load_from_string(self, domain_str: str) -> List[Target]:
        """Load a single target from a string."""
        
        is_wildcard = domain_str.startswith('*.')
        domain = self._normalize_domain(domain_str)
        target = self._validate_target(domain, domain_str, is_wildcard)
        
        if target.is_valid:
            self.logger.info(f"Loaded single target: {target.domain} (wildcard: {target.is_wildcard})")
        else:
            self.logger.error(f"Invalid target: {domain_str} - {target.validation_error}")
        
        return [target] if target.is_valid else []
    
    def _normalize_domain(self, domain_input: str) -> str:
        """
        Normalize domain input.
        Handles:
        - Wildcard domains (*.example.com -> example.com)
        - URLs (https://example.com -> example.com)
        - Domains with paths (example.com/path -> example.com)
        - Domains with ports (example.com:8080 -> example.com)
        """
        
        # Remove protocol
        domain = re.sub(r'^https?://', '', domain_input.lower())
        
        # Remove wildcard prefix
        if domain.startswith('*.'):
            domain = domain[2:]
        
        # Remove path
        domain = domain.split('/')[0]
        
        # Remove port
        domain = domain.split(':')[0]
        
        # Remove trailing dots
        domain = domain.rstrip('.')
        
        return domain
    
    def _validate_target(self, domain: str, original: str, is_wildcard: bool = False) -> Target:
        """Validate a target domain."""
        
        # Check domain format
        domain_pattern = re.compile(
            r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$'
        )
        
        if not domain_pattern.match(domain):
            return Target(
                domain=domain,
                original=original,
                is_valid=False,
                validation_error="Invalid domain format",
                is_wildcard=is_wildcard
            )
        
        # Check for suspicious patterns
        suspicious_patterns = [
            (r'\.\.', "Consecutive dots"),
            (r'^-', "Starts with hyphen"),
            (r'-$', "Ends with hyphen"),
            (r'[^a-zA-Z0-9\-\.]', "Invalid characters")
        ]
        
        for pattern, error_msg in suspicious_patterns:
            if re.search(pattern, domain):
                return Target(
                    domain=domain,
                    original=original,
                    is_valid=False,
                    validation_error=error_msg,
                    is_wildcard=is_wildcard
                )
        
        return Target(
            domain=domain, 
            original=original, 
            is_valid=True, 
            is_wildcard=is_wildcard
        )
    
    def get_unique_domains(self) -> Set[str]:
        """Get set of unique domain names."""
        return {target.domain for target in self.targets if target.is_valid}
    
    def get_wildcard_targets(self) -> List[Target]:
        """Get only wildcard targets (for subdomain enumeration)."""
        return [t for t in self.targets if t.is_valid and t.is_wildcard]
    
    def get_specific_targets(self) -> List[Target]:
        """Get only specific targets (no subdomain enumeration needed)."""
        return [t for t in self.targets if t.is_valid and not t.is_wildcard]
    
    def get_targets_by_tld(self) -> Dict[str, List[Target]]:
        """Group targets by TLD."""
        tld_groups = {}
        
        for target in self.targets:
            if not target.is_valid:
                continue
            
            tld = target.domain.split('.')[-1]
            if tld not in tld_groups:
                tld_groups[tld] = []
            tld_groups[tld].append(target)
        
        return tld_groups
    
    def get_statistics(self) -> dict:
        """Get statistics about loaded targets."""
        valid_targets = [t for t in self.targets if t.is_valid]
        wildcard_targets = [t for t in valid_targets if t.is_wildcard]
        specific_targets = [t for t in valid_targets if not t.is_wildcard]
        
        return {
            'total_targets': len(self.targets),
            'valid_targets': len(valid_targets),
            'invalid_targets': len([t for t in self.targets if not t.is_valid]),
            'wildcard_targets': len(wildcard_targets),
            'specific_targets': len(specific_targets),
            'unique_domains': len(self.get_unique_domains()),
            'targets_by_tld': {tld: len(targets) for tld, targets in self.get_targets_by_tld().items()}
        }