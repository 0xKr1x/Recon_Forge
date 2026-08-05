"""File utility functions."""

from pathlib import Path
from typing import List, Any
import json
import gzip


class FileUtils:
    """Utility class for file operations."""
    
    @staticmethod
    def ensure_dir(path: Path) -> None:
        """Ensure directory exists."""
        path.mkdir(parents=True, exist_ok=True)
    
    @staticmethod
    def write_lines(filepath: Path, lines: List[str]) -> None:
        """Write lines to a text file."""
        filepath.parent.mkdir(parents=True, exist_ok=True)
        with open(filepath, 'w') as f:
            f.write('\n'.join(lines))
    
    @staticmethod
    def read_lines(filepath: Path) -> List[str]:
        """Read lines from a text file."""
        if not filepath.exists():
            return []
        with open(filepath, 'r') as f:
            return [line.strip() for line in f if line.strip()]
    
    @staticmethod
    def write_json(filepath: Path, data: Any, compress: bool = False) -> None:
        """Write JSON data to a file, optionally compressed."""
        filepath.parent.mkdir(parents=True, exist_ok=True)
        
        if compress:
            with gzip.open(f"{filepath}.gz", 'wt', encoding='utf-8') as f:
                json.dump(data, f, indent=2)
        else:
            with open(filepath, 'w') as f:
                json.dump(data, f, indent=2)