"""
Core Module

Provides domain models, constants, and exceptions for RansomExtractor.
"""

from .constants import (
    KNOWN_SIGNATURES,
    SYMMETRIC_ALGORITHMS,
    KDF_ALGORITHMS,
    CRYPTO_API_FUNCTIONS,
    DEFAULT_SETTINGS,
)

from .errors import (
    RansomExtractorError,
    AnalysisError,
    StaticAnalysisError,
    DynamicAnalysisError,
    IDAError,
    DecryptionError,
    ConfigurationError,
)

from .models import (
    PluginResult,
    StaticAnalysisResult,
    HookingEvent,
    HookingLog,
    KeyCandidate,
    IVCandidate,
    Combination,
    DecryptionResult,
    AnalysisConfig,
)

__all__ = [
    # Constants
    'KNOWN_SIGNATURES',
    'SYMMETRIC_ALGORITHMS',
    'KDF_ALGORITHMS',
    'CRYPTO_API_FUNCTIONS',
    'DEFAULT_SETTINGS',

    # Errors
    'RansomExtractorError',
    'AnalysisError',
    'StaticAnalysisError',
    'DynamicAnalysisError',
    'IDAError',
    'DecryptionError',
    'ConfigurationError',

    # Models
    'PluginResult',
    'StaticAnalysisResult',
    'HookingEvent',
    'HookingLog',
    'KeyCandidate',
    'IVCandidate',
    'Combination',
    'DecryptionResult',
    'AnalysisConfig',
]
