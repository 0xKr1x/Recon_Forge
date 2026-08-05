"""Validation utilities for domains and targets."""

import re
from typing import Tuple, Optional
from urllib.parse import urlparse


class DomainValidator:
    """Validate and normalize domain names."""
    
    @staticmethod
    def validate_domain(domain: str) -> Tuple[bool, Optional[str]]:
        """
        Validate a domain name.
        
        Returns:
            (is_valid, error_message)
        """
        
        # Remove protocol and path for validation
        clean_domain = DomainValidator.normalize_domain(domain)
        
        # Check length
        if len(clean_domain) > 253:
            return False, "Domain too long (max 253 characters)"
        
        # Check pattern
        domain_pattern = re.compile(
            r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$'
        )
        
        if not domain_pattern.match(clean_domain):
            return False, "Invalid domain format"
        
        # Check each label
        labels = clean_domain.split('.')
        for label in labels:
            if len(label) > 63:
                return False, f"Label '{label}' exceeds 63 characters"
            if label.startswith('-') or label.endswith('-'):
                return False, f"Label '{label}' starts or ends with hyphen"
        
        return True, None
    
    @staticmethod
    def normalize_domain(domain_input: str) -> str:
        """Normalize domain by removing protocol, path, and port."""
        
        # Remove protocol
        domain = re.sub(r'^[a-zA-Z]+://', '', domain_input)
        
        # Remove wildcard prefix
        if domain.startswith('*.'):
            domain = domain[2:]
        
        # Remove path
        domain = domain.split('/')[0]
        
        # Remove port
        domain = domain.split(':')[0]
        
        # Remove trailing dots
        domain = domain.rstrip('.')
        
        # Convert to lowercase
        domain = domain.lower()
        
        return domain
    
    @staticmethod
    def extract_root_domain(domain: str) -> str:
        """Extract root domain (e.g., sub.example.com -> example.com)."""
        
        normalized = DomainValidator.normalize_domain(domain)
        parts = normalized.split('.')
        
        # Handle special TLDs like .co.uk
        special_tlds = {'co.uk', 'org.uk', 'com.au', 'com.br', 'co.jp'}
        
        if len(parts) >= 2:
            last_two = '.'.join(parts[-2:])
            if last_two in special_tlds:
                return '.'.join(parts[-3:]) if len(parts) >= 3 else last_two
        
        return '.'.join(parts[-2:]) if len(parts) >= 2 else normalized


class WildcardHandler:
    """Handle wildcard domain specifications."""
    
    @staticmethod
    def is_wildcard(domain: str) -> bool:
        """Check if domain specification includes wildcard."""
        return domain.strip().startswith('*.')
    
    @staticmethod
    def extract_root_from_wildcard(wildcard_domain: str) -> str:
        """Extract root domain from wildcard specification."""
        if WildcardHandler.is_wildcard(wildcard_domain):
            return wildcard_domain[2:].strip()
        return wildcard_domain
    
    @staticmethod
    def expand_wildcards(domains: list) -> list:
        """Expand a list of domains, handling wildcards appropriately."""
        
        expanded = []
        for domain in domains:
            if WildcardHandler.is_wildcard(domain):
                root = WildcardHandler.extract_root_from_wildcard(domain)
                expanded.append(root)
            else:
                expanded.append(domain)
        
        return list(set(expanded))  # Remove duplicates