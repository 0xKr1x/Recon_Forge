"""Modules package for Recon Forge."""

from .subdomain.subfinder import SubfinderModule
from .subdomain.assetfinder import AssetfinderModule
from .subdomain.crtsh import CrtshModule
from .resolution.dnsx import DnsxModule
from .resolution.httpx import HttpxModule
from .processing.deduplicator import DeduplicatorModule
from .crawling.wayback import WaybackModule
from .crawling.katana import KatanaModule

__all__ = [
    'SubfinderModule',
    'AssetfinderModule', 
    'CrtshModule',
    'DnsxModule',
    'HttpxModule',
    'DeduplicatorModule',
    'WaybackModule',
    'KatanaModule'
]