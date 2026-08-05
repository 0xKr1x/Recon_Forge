"""Custom exceptions for the Recon Forge framework."""

class ReconForgeError(Exception):
    """Base exception for Recon Forge."""
    pass

class ModuleExecutionError(ReconForgeError):
    """Raised when a module fails to execute."""
    pass

class ToolNotFoundError(ReconForgeError):
    """Raised when required tool is not found in PATH."""
    pass

class ConfigurationError(ReconForgeError):
    """Raised for configuration-related errors."""
    pass

class ContextError(ReconForgeError):
    """Raised for context-related errors."""
    pass