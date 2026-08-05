"""Configuration loading and management."""

import yaml
from pathlib import Path
from typing import Dict, Any, Optional
from dataclasses import dataclass
from .exceptions import ConfigurationError


@dataclass
class ToolConfig:
    """Configuration for external tools."""
    
    subfinder: Dict[str, Any]
    amass: Dict[str, Any]
    dnsx: Dict[str, Any]
    httpx: Dict[str, Any]
    katana: Dict[str, Any]
    gf: Dict[str, Any]
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'ToolConfig':
        """Create ToolConfig from dictionary."""
        return cls(
            subfinder=data.get('subfinder', {}),
            amass=data.get('amass', {}),
            dnsx=data.get('dnsx', {}),
            httpx=data.get('httpx', {}),
            katana=data.get('katana', {}),
            gf=data.get('gf', {})
        )


class ConfigLoader:
    """Load and manage configuration."""
    
    def __init__(self, config_path: Optional[Path] = None):
        self.config_path = config_path or Path(__file__).parent.parent / "config" / "config.yaml"
        self.config: Dict[str, Any] = {}
        self.load_config()
    
    def load_config(self) -> None:
        """Load configuration from YAML file."""
        if not self.config_path.exists():
            self.create_default_config()
        
        try:
            with open(self.config_path, 'r') as f:
                self.config = yaml.safe_load(f)
        except Exception as e:
            raise ConfigurationError(f"Failed to load config: {e}")
    
    def create_default_config(self) -> None:
        """Create default configuration file."""
        default_config = {
            'tools': {
                'subfinder': {
                    'timeout': 300,
                    'threads': 100,
                    'recursive': True
                },
                'amass': {
                    'timeout': 600,
                    'passive': True,
                    'threads': 200
                },
                'dnsx': {
                    'timeout': 60,
                    'threads': 100,
                    'retries': 3
                },
                'httpx': {
                    'timeout': 10,
                    'threads': 100,
                    'follow_redirects': True,
                    'status_code': True,
                    'title': True
                },
                'katana': {
                    'depth': 5,
                    'timeout': 300,
                    'parallelism': 10
                },
                'gf': {
                    'patterns': ['xss', 'sqli', 'lfi', 'rce', 'ssrf']
                }
            },
            'concurrency': {
                'max_parallel_modules': 5,
                'max_tools_per_module': 3
            },
            'output': {
                'format': ['json', 'txt'],
                'save_intermediate': True
            },
            'logging': {
                'level': 'INFO',
                'file': 'output/recon_forge.log'
            }
        }
        
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.config_path, 'w') as f:
            yaml.dump(default_config, f, default_flow_style=False)
        
        self.config = default_config
    
    def get_tool_config(self, tool_name: str) -> Dict[str, Any]:
        """Get configuration for specific tool."""
        return self.config.get('tools', {}).get(tool_name, {})
    
    def get_concurrency_config(self) -> Dict[str, Any]:
        """Get concurrency configuration."""
        return self.config.get('concurrency', {})
    
    def get_output_config(self) -> Dict[str, Any]:
        """Get output configuration."""
        return self.config.get('output', {})