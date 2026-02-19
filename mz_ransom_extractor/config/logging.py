"""
Logging Configuration

Centralized logging setup for the entire pipeline.
"""

import logging
import sys
from pathlib import Path
from typing import Optional

from .settings import Settings


def setup_logging(
    module_name: str,
    level: Optional[int] = None,
    log_file: Optional[Path] = None
) -> logging.Logger:
    """
    Setup consistent logging across all modules.

    Args:
        module_name: Name of the module (usually __name__)
        level: Logging level (default: from Settings)
        log_file: Optional log file path

    Returns:
        Configured logger instance
    """
    if level is None:
        level = getattr(logging, Settings.LOG_LEVEL)

    logger = logging.getLogger(module_name)

    # Avoid duplicate handlers
    if logger.handlers:
        return logger

    # Console handler
    console_handler = logging.StreamHandler(sys.stdout)
    console_formatter = logging.Formatter(Settings.LOG_FORMAT)
    console_handler.setFormatter(console_formatter)
    logger.addHandler(console_handler)

    # Optional file handler
    if log_file:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(log_file, encoding='utf-8')
        file_formatter = logging.Formatter(Settings.LOG_FORMAT)
        file_handler.setFormatter(file_formatter)
        logger.addHandler(file_handler)

    logger.setLevel(level)
    logger.propagate = False  # Don't propagate to root logger

    return logger


def get_logger(name: str) -> logging.Logger:
    """
    Get a logger instance.

    If the logger doesn't exist, creates it with default settings.

    Args:
        name: Logger name

    Returns:
        Logger instance
    """
    logger = logging.getLogger(name)
    if not logger.handlers:
        return setup_logging(name)
    return logger
