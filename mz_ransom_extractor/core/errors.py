"""
Core Exceptions

Domain-specific exceptions for ransomware analysis pipeline.
"""


class RansomExtractorError(Exception):
    """Base exception for all RansomExtractor errors."""
    pass


# ============ Analysis Errors ============

class AnalysisError(RansomExtractorError):
    """Base class for analysis-related errors."""
    pass


class StaticAnalysisError(AnalysisError):
    """Error during static analysis (IDA Pro, plugins)."""
    pass


class DynamicAnalysisError(AnalysisError):
    """Error during dynamic analysis parsing."""
    pass


class AggregationError(AnalysisError):
    """Error during artifact aggregation."""
    pass


# ============ IDA Errors ============

class IDAError(RansomExtractorError):
    """Base class for IDA Pro related errors."""
    pass


class IDAInitializationError(IDAError):
    """Failed to initialize IDA Pro."""
    pass


class IDAPluginError(IDAError):
    """Error running IDA Pro plugin."""
    pass


class IDADatabaseError(IDAError):
    """Error with IDA database (creation, loading, saving)."""
    pass


# ============ Decryption Errors ============

class DecryptionError(RansomExtractorError):
    """Base class for decryption-related errors."""
    pass


class KeyExtractionError(DecryptionError):
    """Failed to extract keys from analysis artifacts."""
    pass


class DerivationError(DecryptionError):
    """Error during key derivation (KDF chain)."""
    pass


class AlgorithmError(DecryptionError):
    """Error with cryptographic algorithm execution."""
    pass


class ValidationError(DecryptionError):
    """Decryption validation failed (header mismatch, etc.)."""
    pass


# ============ Configuration Errors ============

class ConfigurationError(RansomExtractorError):
    """Configuration or environment setup error."""
    pass


class IDAEnvironmentError(ConfigurationError):
    """IDA Pro environment not properly configured."""
    pass


class PathError(ConfigurationError):
    """Invalid path or missing directory."""
    pass


# ============ MCP/Integration Errors ============

class IntegrationError(RansomExtractorError):
    """Error in MCP/LLM integration layer."""
    pass


class PromptGenerationError(IntegrationError):
    """Failed to generate LLM prompt."""
    pass


class TemplateError(IntegrationError):
    """Error with template generation."""
    pass
