"""
Base Plugin Interface

Abstract base class for IDA Pro plugin wrappers.
"""

from abc import ABC, abstractmethod
from pathlib import Path
from typing import Dict, Any, Optional
import sys

from ....core.errors import IDAPluginError
from ....core.models import PluginResult
from ....config import Settings


class BasePlugin(ABC):
    """
    Abstract base class for IDA Pro plugin wrappers.

    Each plugin wrapper is responsible for:
    1. Executing the plugin within IDA
    2. Parsing the plugin's output
    3. Returning structured results
    """

    def __init__(self, output_dir: Path, re_plugins_dir: Optional[Path] = None):
        """
        Initialize plugin.

        Args:
            output_dir: Output directory for results
            re_plugins_dir: RE_plugins directory path (defaults to Settings.RE_PLUGINS_DIR)
        """
        self.re_plugins_dir = Path(re_plugins_dir) if re_plugins_dir else Settings.RE_PLUGINS_DIR
        self.output_dir = Path(output_dir)
        self.plugin_name = self.__class__.__name__.replace('Plugin', '')

    @abstractmethod
    def get_plugin_path(self) -> Path:
        """
        Get path to plugin directory.

        Returns:
            Path to plugin directory in re_plugins_dir/
        """
        pass

    @abstractmethod
    def setup_environment(self) -> None:
        """
        Setup plugin-specific environment (sys.path, etc.).

        Should add necessary paths for the plugin to import correctly.
        """
        pass

    @abstractmethod
    def execute(self) -> None:
        """
        Execute the plugin within IDA.

        Should:
        1. Import the plugin module
        2. Create plugin instance
        3. Call plugin.init() and plugin.run()
        4. Handle any plugin-specific logic

        Raises:
            IDAPluginError: If plugin execution fails
        """
        pass

    @abstractmethod
    def parse_results(self) -> Optional[Dict[str, Any]]:
        """
        Parse plugin output files into structured data.

        Returns:
            Parsed results as dictionary, or None if parsing fails

        Raises:
            IDAPluginError: If result files are missing or malformed
        """
        pass

    def run(self) -> PluginResult:
        """
        Run the complete plugin workflow: setup -> execute -> parse.

        Returns:
            PluginResult with success status and data

        This is the main entry point for running a plugin.
        """
        try:
            # Setup
            self.setup_environment()

            # Execute
            self.execute()

            # Parse results
            results = self.parse_results()

            if results is None:
                return PluginResult(
                    plugin_name=self.plugin_name,
                    success=False,
                    error="Failed to parse results"
                )

            return PluginResult(
                plugin_name=self.plugin_name,
                success=True,
                data=results
            )

        except Exception as e:
            return PluginResult(
                plugin_name=self.plugin_name,
                success=False,
                error=str(e)
            )

    def add_to_path(self, path: Path, position: int = 0) -> None:
        """
        Add path to sys.path if not already present.

        Args:
            path: Path to add
            position: Position to insert (default: 0)
        """
        path_str = str(path)
        if path_str not in sys.path:
            sys.path.insert(position, path_str)

    def remove_from_path(self, path: Path) -> None:
        """
        Remove path from sys.path.

        Args:
            path: Path to remove
        """
        path_str = str(path)
        if path_str in sys.path:
            sys.path.remove(path_str)

    def validate_output_file(self, file_path: Path, file_type: str = "output") -> None:
        """
        Validate that an output file exists.

        Args:
            file_path: Path to validate
            file_type: Description of file type (for error messages)

        Raises:
            IDAPluginError: If file doesn't exist
        """
        if not file_path.exists():
            raise IDAPluginError(
                f"{self.plugin_name} {file_type} file not found: {file_path}"
            )
