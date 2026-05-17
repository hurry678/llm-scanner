"""Custom exceptions for LLM-Scanner."""


class LLMScannerError(Exception):
    """Base exception for all LLM-Scanner errors."""
    pass


class ConfigurationError(LLMScannerError):
    """Raised when configuration is invalid."""
    pass


class AdapterError(LLMScannerError):
    """Raised when an API adapter encounters an error."""
    pass


class ConnectionError(AdapterError):
    """Raised when connection to target API fails."""
    pass


class AuthenticationError(AdapterError):
    """Raised when API authentication fails."""
    pass


class RateLimitExceededError(AdapterError):
    """Raised when API rate limit is exceeded."""
    pass


class UnsupportedApiTypeError(LLMScannerError):
    """Raised when an unsupported API type is specified."""
    pass


class AttackNotFoundError(LLMScannerError):
    """Raised when a requested attack module is not found."""
    pass


class PayloadLoadError(LLMScannerError):
    """Raised when attack payloads fail to load."""
    pass


class JudgeError(LLMScannerError):
    """Raised when the judgment engine fails."""
    pass


class ReportGenerationError(LLMScannerError):
    """Raised when report generation fails."""
    pass
