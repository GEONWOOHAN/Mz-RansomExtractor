"""
RansomExtractor Pipeline

Main orchestrator for the 4-phase ransomware analysis pipeline.
"""

import shutil
from pathlib import Path
from typing import Optional, Dict, Any

from ..config import setup_ida_environment, PathManager, Settings, get_logger
from ..core.errors import RansomExtractorError
from ..utils.architecture import detect_architecture
from ..analysis import IDARunner, ArtifactAggregator
from ..llm import LLMOrchestrator


logger = get_logger(__name__)


class RansomExtractorPipeline:
    """
    Main pipeline orchestrator for ransomware analysis.

    Pipeline phases:
    1. Architecture Detection - Detects x86 vs x64
    2. Static Analysis - IDA Pro + plugins
    3. Artifact Aggregation - Combines static, dynamic, memory data
    4. Decryption Analysis - LLM prompt generation
    """

    def __init__(
        self,
        binary_path: str,
        refer_folder: Optional[str] = None,
        output_dir: Optional[str] = None,
        re_plugins_dir: Optional[str] = None,
    ):
        """
        Initialize RansomExtractor pipeline.

        Args:
            binary_path: Path to ransomware binary
            refer_folder: Directory with hooking logs, memory dumps, encrypted files
                         (defaults to Settings.DEFAULT_REFER_FOLDER)
            output_dir: Output directory for all results
                       (defaults to Settings.PROJECT_ROOT / Settings.OUTPUT_DIR)
            re_plugins_dir: RE_plugins directory path
                           (defaults to Settings.RE_PLUGINS_DIR)
        """
        # Setup IDA environment first
        setup_ida_environment()

        self.binary_path = Path(binary_path).resolve()

        # Use default paths from Settings if not provided
        if refer_folder:
            self.refer_folder = Path(refer_folder).resolve()
        else:
            self.refer_folder = Settings.DEFAULT_REFER_FOLDER

        if output_dir:
            self.output_dir = Path(output_dir).resolve()
        else:
            self.output_dir = Settings.PROJECT_ROOT / Settings.OUTPUT_DIR

        if re_plugins_dir:
            self.re_plugins_dir = Path(re_plugins_dir).resolve()
        else:
            self.re_plugins_dir = Settings.RE_PLUGINS_DIR

        # Validate inputs
        if not self.binary_path.exists():
            raise FileNotFoundError(f"Binary not found: {binary_path}")
        if not self.refer_folder.exists():
            raise FileNotFoundError(f"Reference folder not found: {self.refer_folder}")

        # Create output directory structure
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.static_output = self.output_dir / "static_analysis"
        self.decryption_output = self.output_dir / "decryption_analysis"

        # State
        self.arch: Optional[str] = None
        self.is_x86: bool = False

    def print_banner(self) -> None:
        """Print ASCII banner."""
        banner = r"""
======================================================================

   ____                                 _____      _
  |  _ \ __ _ _ __  ___  ___  _ __ ___| ____|_  _| |_ _ __
  | |_) / _` | '_ \/ __|/ _ \| '_ ` _ \  _| \ \/ / __| '__|
  |  _ < (_| | | | \__ \ (_) | | | | | | |___ >  <| |_| |
  |_| \_\__,_|_| |_|___/\___/|_| |_| |_|_____/_/\_\\__|_|

  Automated Ransomware Analysis & Decryption Pipeline
  Static (IDA) + Dynamic (Hooks/Dumps) + LLM (MCP)

======================================================================
"""
        print(banner)

    def _print_phase(self, phase_number: int, phase_name: str) -> None:
        """Print phase header."""
        print("\n" + "=" * 70)
        print(f"PHASE {phase_number}: {phase_name}")
        print("=" * 70 + "\n")

    def phase1_detect_architecture(self) -> str:
        """
        Phase 1: Detect binary architecture.

        Returns:
            Architecture string ('x86' or 'x64')
        """
        self._print_phase(1, "Binary Architecture Detection")

        self.arch = detect_architecture(str(self.binary_path))
        self.is_x86 = (self.arch == 'x86')

        print(f"[+] Detected architecture: {self.arch}")

        return self.arch

    def phase2_static_analysis(self) -> Dict[str, Any]:
        """
        Phase 2: Run IDA Pro static analysis.

        Returns:
            Static analysis results dictionary
        """
        self._print_phase(2, "Static Analysis (IDA Pro + Plugins)")

        runner = IDARunner(self.binary_path, self.static_output, self.re_plugins_dir)
        result = runner.generate_static_analysis()

        return result.to_dict()

    def phase3_aggregate_artifacts(self) -> Dict[str, Any]:
        """
        Phase 3: Aggregate all artifacts.

        Returns:
            Aggregated analysis dictionary
        """
        self._print_phase(3, "Artifact Aggregation")

        static_json = self.static_output / "static_analysis.json"
        aggregated_json = self.output_dir / "aggregated_analysis.json"

        aggregator = ArtifactAggregator(
            str(static_json),
            str(self.refer_folder),
            str(aggregated_json)
        )

        aggregated_results = aggregator.aggregate()
        aggregator.print_summary(aggregated_results)

        return aggregated_results

    def phase4_decryption_analysis(self) -> bool:
        """
        Phase 4: Generate decryption analysis and LLM prompt.

        Returns:
            True if successful
        """
        self._print_phase(4, "Automated Decryption + LLM Analysis")

        aggregated_json = self.output_dir / "aggregated_analysis.json"

        orchestrator = LLMOrchestrator(
            aggregated_json_path=str(aggregated_json),
            output_dir=str(self.decryption_output)
        )

        orchestrator.run_interactive_analysis()
        orchestrator.create_template_note()

        return True

    def run(self) -> bool:
        """
        Execute the complete analysis pipeline.

        Returns:
            True if all phases completed successfully
        """
        self.print_banner()

        print(f"[*] Binary: {self.binary_path.name}")
        print(f"[*] Reference folder: {self.refer_folder}")
        print(f"[*] RE_plugins: {self.re_plugins_dir}")
        print(f"[*] Output directory: {self.output_dir}")

        try:
            # Phase 1: Detect architecture
            self.phase1_detect_architecture()

            # Phase 2: Static analysis
            self.phase2_static_analysis()

            # Phase 3: Aggregate artifacts
            self.phase3_aggregate_artifacts()

            # Phase 4: Decryption analysis
            self.phase4_decryption_analysis()

            # Cleanup IDA database files and cache
            self._cleanup_ida_databases()
            self._cleanup_pycache()

            # Final summary
            self._print_final_summary()

            return True

        except RansomExtractorError as e:
            print(f"\n[!] Pipeline failed: {e}")
            logger.error(f"Pipeline failed: {e}")
            return False
        except Exception as e:
            print(f"\n[!] Unexpected error: {e}")
            logger.exception("Unexpected pipeline error")
            return False

    def _cleanup_ida_databases(self) -> None:
        """Remove IDA database files after analysis."""
        # IDA DB extensions
        ida_extensions = ['.idb', '.i64', '.id0', '.id1', '.id2', '.nam', '.til']

        # Search in static_output directory
        for ext in ida_extensions:
            for db_file in self.static_output.glob(f'*{ext}'):
                try:
                    db_file.unlink()
                    logger.debug(f"Removed: {db_file.name}")
                except Exception as e:
                    logger.warning(f"Failed to remove {db_file}: {e}")

        # Also check project root for any stray IDA files
        for ext in ['.idb', '.i64']:
            for db_file in self.output_dir.parent.glob(f'{self.binary_path.stem}*{ext}'):
                try:
                    db_file.unlink()
                    logger.debug(f"Removed: {db_file.name}")
                except Exception as e:
                    logger.warning(f"Failed to remove {db_file}: {e}")

    def _cleanup_pycache(self) -> None:
        """Remove __pycache__ directories after analysis."""
        # Get project root (mz_ransom_extractor package directory)
        package_root = Path(__file__).parent.parent

        for pycache_dir in package_root.rglob('__pycache__'):
            try:
                shutil.rmtree(pycache_dir)
                logger.debug(f"Removed: {pycache_dir}")
            except Exception as e:
                logger.warning(f"Failed to remove {pycache_dir}: {e}")

    def _print_final_summary(self) -> None:
        """Print final pipeline summary."""
        print("\n" + "=" * 70)
        print("PIPELINE COMPLETE")
        print("=" * 70)

        print(f"\n[+] All phases completed successfully!")
        print(f"\n[+] Output structure:")
        print(f"    {self.output_dir}/")
        print(f"    ├── static_analysis/")
        print(f"    │   └── static_analysis.json")
        print(f"    ├── aggregated_analysis.json")
        print(f"    └── decryption_analysis/")
        print(f"        ├── llm_prompt.txt")
        print(f"        ├── decrypt_result.json")
        print(f"        └── template_access.md")

        print(f"\n[+] Next steps:")
        print(f"    1. Register MCP server:")
        print(f"       python RansomExtractor-mcp/server.py --install")
        print(f"    2. Open this project in Claude Code/Cursor")
        print(f"    3. Run: start_ransomware_analysis()")
        print(f"    4. If successful, decrypted files will be in:")
        print(f"       referFolder/DecryptedFiles/")

        print("\n" + "=" * 70)
