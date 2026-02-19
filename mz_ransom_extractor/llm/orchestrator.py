"""
LLM Orchestrator

Orchestrates LLM-based decryption analysis workflow.
"""

import json
from pathlib import Path
from typing import Dict, List, Any, Optional

from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn
from rich.console import Console

from .prompt_builder import PromptBuilder
from .template_generator import TemplateGenerator
from ..decryption.decrypt import DecryptionEngine


class LLMOrchestrator:
    """Orchestrates LLM-based decryption analysis via MCP."""

    def __init__(self, aggregated_json_path: str, output_dir: str):
        """
        Initialize the orchestrator.

        Args:
            aggregated_json_path: Path to aggregated artifacts JSON
            output_dir: Directory to store decryption results
        """
        self.aggregated_json_path = Path(aggregated_json_path)
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

        if not self.aggregated_json_path.exists():
            raise FileNotFoundError(f"Aggregated JSON not found: {aggregated_json_path}")

        with open(self.aggregated_json_path, "r", encoding="utf-8") as f:
            self.aggregated_data: Dict[str, Any] = json.load(f)

        self.prompt_builder = PromptBuilder(self.aggregated_data)
        self.template_generator = TemplateGenerator(self.output_dir)

    def _safe_get(self, obj: Any, path: List[str], default: Any = None) -> Any:
        """Safe nested getter for dict-like structures."""
        cur = obj
        for key in path:
            if not isinstance(cur, dict) or key not in cur:
                return default
            cur = cur[key]
        return cur

    def _extract_encrypted_extension(self) -> str:
        """Extract encrypted file extension from aggregated data."""
        encrypted_files = self._safe_get(self.aggregated_data, ["encrypted_files"], []) or []

        if not encrypted_files:
            return ".encrypted"

        first_file = encrypted_files[0]
        ext = first_file.get("extension", "")

        if ext:
            return ext

        filename = first_file.get("filename", "")
        if "." in filename:
            return "." + filename.split(".")[-1]

        return ".encrypted"

    def _extract_encrypted_dir(self) -> Path:
        """Extract encrypted files directory from aggregated data."""
        encrypted_files = self._safe_get(self.aggregated_data, ["encrypted_files"], []) or []

        if not encrypted_files:
            return Path(self.output_dir).parent / "referFolder" / "EnCryptFile"

        first_file_path = encrypted_files[0].get("path", "")
        if first_file_path:
            return Path(first_file_path).parent

        return Path(self.output_dir).parent / "referFolder" / "EnCryptFile"

    def run_decrypt_py(self, encrypted_ext: str, encrypted_dir: Path) -> Dict:
        """
        Run decryption engine.

        Args:
            encrypted_ext: Encrypted file extension (e.g., .NITROGEN)
            encrypted_dir: Directory with encrypted files

        Returns:
            Decrypt result dictionary
        """
        decrypted_output = encrypted_dir.parent / "DecryptedFiles"

        try:
            engine = DecryptionEngine(
                aggregated_json_path=self.aggregated_json_path,
                encrypted_dir=encrypted_dir,
                output_dir=decrypted_output,
            )

            decrypt_result = engine.run(encrypted_ext=encrypted_ext)

            # Copy result to output dir
            import shutil
            result_json_path = decrypted_output / "decrypt_result.json"
            if result_json_path.exists():
                mcp_result_path = self.output_dir / "decrypt_result.json"
                shutil.copy2(result_json_path, mcp_result_path)

            return decrypt_result

        except Exception as e:
            return {
                "success": False,
                "status": "error",
                "error_message": f"Decryption engine failed: {str(e)}"
            }

    def _format_failed_combinations(self, failed_combos: list) -> str:
        """Format failed combinations for display."""
        if not failed_combos:
            return "None recorded (decrypt.py may have stopped early)"

        lines = []
        for i, combo in enumerate(failed_combos[:10], 1):
            lines.append(f"{i}. {combo}")

        if len(failed_combos) > 10:
            lines.append(f"... and {len(failed_combos) - 10} more combinations")

        return "\n".join(lines)

    def integrate_decrypt_results(self, decrypt_result: Dict) -> str:
        """
        Integrate decrypt.py results into the LLM prompt.

        Args:
            decrypt_result: Result dictionary from decrypt.py

        Returns:
            Formatted result section for LLM prompt
        """
        status = decrypt_result.get("status", "unknown")
        success = bool(decrypt_result.get("success", False))

        summary = decrypt_result.get("summary") or {}
        total_files = summary.get("total_files", "N/A")
        dec_files = summary.get("decrypted_files", "N/A")
        success_rate = summary.get("success_rate", "N/A")

        working_combos = decrypt_result.get("working_combinations", []) or []
        decrypted_files = decrypt_result.get("decrypted_files", []) or []
        failed_combos = decrypt_result.get("failed_combinations") or decrypt_result.get("failed_attempts") or []
        total_tested = decrypt_result.get("total_combinations_tested", decrypt_result.get("combinations_tested", "N/A"))
        err_msg = decrypt_result.get("error_message", "")

        if success:
            combo_lines: List[str] = []
            for idx, combo in enumerate(working_combos, 1):
                algo = combo.get("algorithm", "N/A")
                ctype = combo.get("type", "N/A")
                key_deriv = combo.get("key_derivation") or {}
                iv_deriv = combo.get("iv_derivation") or {}
                dec_logic = combo.get("decryption_logic") or {}

                combo_lines.append(
                    "\n".join([
                        f"- Combination #{idx}:",
                        f"  - Algorithm: {algo}",
                        f"  - Type: {ctype}",
                        f"  - Final Key (hex, prefix): {str(key_deriv.get('final_key_hex',''))[:32]}...",
                        f"  - IV/Nonce (hex, prefix): {str(iv_deriv.get('iv_hex',''))[:32]}...",
                        f"  - Mode/Rounds: {dec_logic.get('mode', dec_logic.get('rounds', 'N/A'))}",
                        f"  - KDF Chain: {' -> '.join(key_deriv.get('derivation_chain', [])) if key_deriv.get('derivation_chain') else 'N/A'}",
                    ])
                )

            params_block = "\n".join(combo_lines) if combo_lines else "- (No working_combinations details provided)"

            file_list = "\n".join([f"  - {Path(p).name}" for p in decrypted_files[:20]])
            if len(decrypted_files) > 20:
                file_list += f"\n  ... and {len(decrypted_files) - 20} more files"
            file_list_display = file_list if file_list.strip() else "  - (No file list provided)"

            return f"""
## AUTOMATED DECRYPTION: SUCCESS (CONFIRMED)

decrypt.py succeeded. Treat the following as **CONFIRMED** and do not perform further analysis.

### Summary
- Total files: {total_files}
- Decrypted: {dec_files}
- Success rate: {success_rate}

### Confirmed decryption parameters (minimal)
{params_block}

### Decrypted file list (preview)
{file_list_display}

### LLM instructions (STRICT)
- STOP all further analysis and decryption attempts.
- DO NOT use IDA Pro or attempt any additional key/IV/KDF reconstruction.
- Generate the final report using `get_template("html_report_success")` only.
- Use only decrypt_result.json-confirmed parameters for the report and the success script.
""".strip()

        failed_preview = self._format_failed_combinations(failed_combos) if isinstance(failed_combos, list) else "N/A"

        return f"""
## AUTOMATED DECRYPTION: NOT SUCCESSFUL

decrypt.py did not find a working solution automatically.

### Summary (reference only)
- Status: {status}
- Total combinations tested: {total_tested}
- Error message (if any): {(err_msg or "N/A")}

### Failed combinations (preview)
{failed_preview}

### LLM instructions (STRICT)
- Use the GLOBAL BASELINE summary and MCP evidence to choose the correct direction (ChaCha vs AES).
- Define and FREEZE K (key candidates) and V (IV/nonce candidates) before attempts.
- Perform up to FIVE (5) attempts where ONLY mode and/or KDF changes; K and V MUST remain fixed.
- If still failing after 5 attempts: STOP and produce `get_template("html_report_failure")`.
""".strip()

    def save_prompt(self, prompt: str) -> Path:
        """Save the generated prompt to a file."""
        prompt_path = self.output_dir / "llm_prompt.txt"
        prompt_path.write_text(prompt, encoding='utf-8')
        return prompt_path

    def run_interactive_analysis(self) -> Path:
        """
        Run interactive LLM analysis with automatic decrypt.py execution.

        Returns:
            Path to generated prompt file
        """
        console = Console()

        # Extract encryption info
        encrypted_ext = self._extract_encrypted_extension()
        encrypted_dir = self._extract_encrypted_dir()

        # Total steps: 4 (extract info, run decrypt, generate prompt, save results)
        total_steps = 4

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TaskProgressColumn(),
            console=console,
            transient=False,
        ) as progress:
            task = progress.add_task("[cyan]Extracting encryption info...", total=total_steps)

            # Step 1: Extract encryption info (already done above)
            progress.update(task, completed=1, description="[cyan]Running decryption engine...")

            # Step 2: Run decrypt.py
            decrypt_result = self.run_decrypt_py(encrypted_ext, encrypted_dir)
            progress.update(task, completed=2, description="[cyan]Generating LLM prompt...")

            # Step 3: Generate prompt
            base_prompt = self.prompt_builder.generate_llm_prompt()
            decrypt_section = self.integrate_decrypt_results(decrypt_result)
            final_prompt = base_prompt + "\n" + decrypt_section
            progress.update(task, completed=3, description="[cyan]Saving results...")

            # Step 4: Save prompt and results
            prompt_path = self.save_prompt(final_prompt)

            decrypt_result_path = self.output_dir / "decrypt_result.json"
            with open(decrypt_result_path, 'w', encoding='utf-8') as f:
                json.dump(decrypt_result, f, indent=2, ensure_ascii=False)

            progress.update(task, completed=4, description="[green]Decryption analysis complete")

        # Print summary (aligned with progress bar - 2 spaces for spinner width)
        if decrypt_result.get("success"):
            summary = decrypt_result.get("summary", {})
            console.print(f"  [green][+] Decryption successful: {summary.get('decrypted_files', 0)}/{summary.get('total_files', 0)} files")
        else:
            console.print(f"  [yellow][*] Auto-decryption: {decrypt_result.get('status', 'no solution found')}")
        console.print(f"  [green][+] Prompt saved: {prompt_path.name}")

        return prompt_path

    def create_template_note(self) -> Path:
        """Create template access note."""
        return self.template_generator.create_template_note()
