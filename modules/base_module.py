"""Base module interface for all reconnaissance modules."""

from abc import ABC, abstractmethod
from typing import Dict, Any, Optional, List
from dataclasses import dataclass
from pathlib import Path
import sys
import asyncio

sys.path.append(str(Path(__file__).parent.parent))

from core.context import ReconContext
from core.logger import setup_logger
from utils.executor import AsyncExecutor


@dataclass
class ModuleResult:
    """Result from a module execution."""
    
    success: bool
    data: Any = None
    error: Optional[str] = None
    metadata: Dict[str, Any] = None
    
    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class BaseModule(ABC):
    """Abstract base class for all reconnaissance modules."""
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.name = self.__class__.__name__
        self.config = config or {}
        self.logger = setup_logger(f"module.{self.name}")
        self.executor = AsyncExecutor()
    
    @property
    @abstractmethod
    def dependencies(self) -> List[str]:
        """
        List of module names that must run before this one.
        Return empty list if no dependencies.
        """
        pass
    
    @property
    @abstractmethod
    def output_keys(self) -> List[str]:
        """List of context keys that this module produces."""
        pass
    
    @abstractmethod
    async def run(self, context: ReconContext) -> ModuleResult:
        """
        Execute the module with the given context.
        
        Args:
            context: Shared context containing data from previous modules
            
        Returns:
            ModuleResult containing the execution results
        """
        pass
    
    def validate_context(self, context: ReconContext) -> bool:
        """Validate that required data is present in context."""
        # For modules with dependencies, check if required data exists
        if not self.dependencies:
            return True
        
        # Check if we have data from dependencies
        for dep in self.dependencies:
            if dep not in context.module_results:
                self.logger.debug(f"Waiting for dependency: {dep}")
                return False
        
        return True
    
    def update_context(self, context: ReconContext, result: ModuleResult) -> None:
        """Update the shared context with module results."""
        context.module_results[self.name] = result.metadata
        
        if result.success and result.data:
            # Default implementation - can be overridden by modules
            pass
    
    async def execute_with_retry(self, context: ReconContext, max_retries: int = 2) -> ModuleResult:
        """Execute module with retry logic, but don't retry certain errors."""
        
        for attempt in range(max_retries):
            try:
                # Validate context before running
                if not self.validate_context(context):
                    self.logger.debug(f"Skipping {self.name} - dependencies not met")
                    return ModuleResult(
                        success=False, 
                        error="Dependencies not met", 
                        metadata={'skipped': True}
                    )
                
                result = await self.run(context)
                
                # Don't retry if the error indicates no data to process
                if not result.success and result.error in ['No subdomains', 'No alive domains', 'No URLs']:
                    return result
                
                if result.success:
                    return result
                elif attempt < max_retries - 1:
                    self.logger.warning(f"Attempt {attempt + 1} failed for {self.name}, retrying...")
                    await asyncio.sleep(2 ** attempt)  # Exponential backoff
            except Exception as e:
                self.logger.error(f"Error in module {self.name}: {e}")
                if attempt == max_retries - 1:
                    return ModuleResult(success=False, error=str(e))
        
        return ModuleResult(success=False, error="Max retries exceeded")