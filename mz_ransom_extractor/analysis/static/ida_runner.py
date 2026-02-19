"""
IDA Pro Static Analysis Runner

Orchestrates IDA Pro execution and plugin workflow.
Uses subprocess with socket communication for progress tracking.
"""

import sys
import time
import json
import socket
import subprocess
from pathlib import Path
from typing import Optional

from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn
from rich.console import Console

from ...core.errors import IDAInitializationError, StaticAnalysisError
from ...core.models import StaticAnalysisResult
from ...config import PathManager, Settings
from ...utils.architecture import detect_architecture
from ...utils.fs import save_json


class IDARunner:
    """
    Orchestrates IDA Pro static analysis with plugins.

    Uses subprocess with socket communication for real-time progress updates.
    IDA's verbose output goes to stdout/stderr which are discarded.
    """

    def __init__(self, binary_path: Path, output_dir: Path, re_plugins_dir: Optional[Path] = None):
        """
        Initialize IDA runner.

        Args:
            binary_path: Path to binary to analyze
            output_dir: Output directory for results
            re_plugins_dir: RE_plugins directory path (defaults to Settings.RE_PLUGINS_DIR)
        """
        self.binary_path = Path(binary_path).resolve()
        self.output_dir = Path(output_dir).resolve()
        self.output_dir.mkdir(parents=True, exist_ok=True)

        # RE_plugins directory from settings or override
        self.re_plugins_dir = Path(re_plugins_dir) if re_plugins_dir else Settings.RE_PLUGINS_DIR

        # Detect architecture
        self.arch = detect_architecture(str(self.binary_path))
        self.is_x86 = (self.arch == 'x86')

        # IDA database path
        path_manager = PathManager(self.output_dir)
        self.idb_path = path_manager.get_idb_path(self.binary_path, self.arch)

        # Worker script path
        self.worker_script = Path(__file__).parent / "ida_worker.py"

    def generate_static_analysis(self) -> StaticAnalysisResult:
        """
        Run complete static analysis pipeline with progress bar.

        Returns:
            StaticAnalysisResult with all plugin results

        Raises:
            StaticAnalysisError: If analysis fails
        """
        # Initialize result
        result = StaticAnalysisResult(
            binary_path=str(self.binary_path),
            binary_name=self.binary_path.name,
            architecture=self.arch,
            analysis_timestamp=time.strftime('%Y-%m-%dT%H:%M:%S'),
            plugins_run=[],
        )

        console = Console()

        # Total steps: x86 = 4, x64 = 3
        total_steps = 4 if self.is_x86 else 3

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TaskProgressColumn(),
            console=console,
            transient=False,
        ) as progress:
            task = progress.add_task("[cyan]Starting IDA analysis...", total=total_steps)

            try:
                # Run subprocess and process socket messages
                worker_result = self._run_ida_with_progress(progress, task)

                if worker_result and worker_result.get('success'):
                    result.mnemocrypt = worker_result.get('mnemocrypt')
                    result.findcrypt = worker_result.get('findcrypt')
                    result.plugins_run = worker_result.get('plugins_run', [])
                    progress.update(task, completed=total_steps, description="[green]Static analysis complete")
                else:
                    error_msg = worker_result.get('error', 'Unknown error') if worker_result else 'No result'
                    progress.update(task, description=f"[red]Analysis failed")
                    raise StaticAnalysisError(f"IDA analysis failed: {error_msg}")

            except subprocess.TimeoutExpired:
                progress.update(task, description="[red]Analysis timed out")
                raise StaticAnalysisError("IDA analysis timed out")

        # Print summary (aligned with progress bar text - 2 spaces for spinner width)
        console.print(f"  [green][+] Plugins executed: {', '.join(result.plugins_run) if result.plugins_run else 'none'}")

        # Save to JSON
        output_path = self.output_dir / "static_analysis.json"
        save_json(result.to_dict(), output_path)

        return result

    def _run_ida_with_progress(self, progress: Progress, task, timeout: int = 600) -> Optional[dict]:
        """
        Run IDA analysis subprocess and update progress via socket.

        Args:
            progress: Rich Progress instance
            task: Progress task ID
            timeout: Timeout in seconds

        Returns:
            Analysis result dict or None
        """
        # Create socket server on random available port
        server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server_socket.bind(('127.0.0.1', 0))  # Bind to random available port
        server_socket.listen(1)
        port = server_socket.getsockname()[1]

        result = None
        client_socket = None

        cmd = [
            sys.executable,
            str(self.worker_script),
            str(self.binary_path),
            str(self.output_dir),
            str(self.idb_path),
            str(self.re_plugins_dir),
            str(self.is_x86),
            str(port)
        ]

        # Start subprocess with stdout/stderr discarded
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        try:
            # Accept connection from worker (with timeout)
            server_socket.settimeout(30)  # 30 seconds to connect
            client_socket, _ = server_socket.accept()
            client_socket.settimeout(timeout)

            # Read messages from socket
            buffer = ""
            got_result = False
            while not got_result:
                try:
                    data = client_socket.recv(4096)
                    if not data:
                        break

                    buffer += data.decode('utf-8')

                    # Process complete lines
                    while '\n' in buffer:
                        line, buffer = buffer.split('\n', 1)
                        line = line.strip()
                        if not line:
                            continue

                        try:
                            msg = json.loads(line)
                            msg_type = msg.get('type')

                            if msg_type == 'progress':
                                step = msg.get('step', 0)
                                description = msg.get('description', '')
                                progress.update(task, completed=step, description=f"[cyan]{description}")

                            elif msg_type == 'result':
                                result = msg.get('data', {})
                                got_result = True
                                break  # Exit inner loop

                        except json.JSONDecodeError:
                            pass

                except socket.timeout:
                    break

            # Wait for process to finish (short timeout since result is already received)
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()

        except subprocess.TimeoutExpired:
            proc.kill()
            raise

        finally:
            if client_socket:
                try:
                    client_socket.close()
                except:
                    pass
            server_socket.close()

        return result
