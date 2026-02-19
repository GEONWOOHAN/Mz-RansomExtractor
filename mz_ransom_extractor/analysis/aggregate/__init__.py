"""
Aggregate Module

Combines all analysis artifacts into unified format.
"""

from .aggregator import ArtifactAggregator
from .file_catalog import FileCatalog

__all__ = [
    'ArtifactAggregator',
    'FileCatalog',
]
