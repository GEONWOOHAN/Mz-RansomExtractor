"""
LLM Prompt Builder

Generates analysis summary and LLM prompts from aggregated artifacts.
"""

from typing import Dict, List, Any, Optional


class PromptBuilder:
    """Builds LLM prompts from aggregated analysis data."""

    def __init__(self, aggregated_data: Dict[str, Any]):
        """
        Initialize prompt builder.

        Args:
            aggregated_data: Loaded aggregated_analysis.json data
        """
        self.data = aggregated_data

    def _safe_get(self, obj: Any, path: List[str], default: Any = None) -> Any:
        """
        Safe nested getter for dict-like structures.

        Example: self._safe_get(data, ["dynamic_analysis", "hooking_logs"], [])
        """
        cur = obj
        for key in path:
            if not isinstance(cur, dict) or key not in cur:
                return default
            cur = cur[key]
        return cur

    def generate_initial_summary(self) -> str:
        """
        Generate a dynamic initial analysis summary from aggregated_analysis.json.
        This summary becomes the baseline for all decryption attempts.

        Returns:
            Formatted summary string
        """
        data = self.data

        # 1) Hooking logs / payload_hex / crypto API flow
        hooking_logs = self._safe_get(data, ["dynamic_analysis", "hooking_logs"], []) or []
        api_funcs: List[str] = []
        payloads: List[str] = []
        cryptgenrandom_present = False

        for log in hooking_logs:
            top_func = str(log.get("function", "")).strip()
            if top_func:
                api_funcs.append(top_func)
                if "cryptgenrandom" in top_func.lower() or "bcryptgenrandom" in top_func.lower():
                    cryptgenrandom_present = True

            top_payload = log.get("payload_hex")
            if isinstance(top_payload, str) and top_payload:
                payloads.append(top_payload)

            events = log.get("events") or []
            for ev in events:
                api = str(ev.get("api", "")).strip()
                if api:
                    api_funcs.append(api)
                    if "cryptgenrandom" in api.lower() or "bcryptgenrandom" in api.lower():
                        cryptgenrandom_present = True

                payload = ev.get("payload_hex")
                if isinstance(payload, str) and payload:
                    payloads.append(payload)

        ignore_apis = {"cryptimportkey"}
        unique_api_funcs = sorted(
            {f for f in api_funcs if f and f.lower() not in ignore_apis}
        )
        payload_lengths = sorted({len(p) for p in payloads})
        num_payloads = len(payloads)

        # 2) Static analysis (findcrypt / mnemocrypt / karta)
        static_findcrypt = self._safe_get(data, ["static_analysis", "findcrypt"], {}) or {}
        static_mnemocrypt = self._safe_get(data, ["static_analysis", "mnemocrypt"], {}) or {}
        static_karta = self._safe_get(data, ["static_analysis", "karta"], {}) or {}

        probable_algos: List[str] = []
        algo_hints: List[str] = []

        constants = static_findcrypt.get("crypto_constants") or []
        const_str = " ".join(str(c) for c in constants).lower()

        if "aes" in const_str:
            probable_algos.append("AES")
        if "expand 32-byte k" in const_str or "chacha" in const_str or "salsa" in const_str:
            if "ChaCha20/Salsa20" not in probable_algos:
                probable_algos.append("ChaCha20/Salsa20")

        m_funcs = static_mnemocrypt.get("crypto_functions") or []
        for f in m_funcs:
            name = str(f.get("name", "")).lower()
            if "aes" in name and "AES" not in probable_algos:
                probable_algos.append("AES")
            if ("chacha" in name or "salsa" in name) and "ChaCha20/Salsa20" not in probable_algos:
                probable_algos.append("ChaCha20/Salsa20")

        karta_matches = static_karta.get("matches") or []
        for m in karta_matches:
            lib = str(m.get("library", "")).lower()
            if "openssl" in lib or "crypto" in lib:
                algo_hints.append("Matches to known crypto library functions via Karta.")

        if not probable_algos:
            probable_algos = ["AES", "ChaCha20/Salsa20"]

        # 3) Memory forensics
        memory_keys = self._safe_get(data, ["memory_forensics", "core_iocs", "crypto_keys"], []) or []
        memory_summary = self._safe_get(data, ["memory_forensics", "summary"], {}) or {}
        total_aes_keys = memory_summary.get("total_aes_keys")
        total_chacha_keys = memory_summary.get("total_chacha20_keys")

        # 4) Evidence-based key-transform patterns
        key_transform_patterns: List[str] = []

        const_names = " ".join(
            str(c.get("name", "")) for c in constants if isinstance(c, dict)
        ).lower()
        mnem_names = " ".join(
            str(f.get("name", "")) for f in m_funcs if isinstance(f, dict)
        ).lower()
        api_all = " ".join(api_funcs).lower()

        if "sha" in const_names or "sha" in const_str or "sha" in mnem_names:
            key_transform_patterns.append(
                "Hash-based key derivation (e.g., SHA-256 over raw key material) suggested by SHA-related constants or function names."
            )
        if "md5" in const_names or "md5" in const_str or "md5" in mnem_names:
            key_transform_patterns.append(
                "Legacy hash-based derivation (e.g., MD5 over raw key material) suggested by MD5-related constants or function names."
            )

        if "cryptderivekey" in api_all or "bcryptderivekey" in api_all:
            key_transform_patterns.append(
                "WinCrypt/BCrypt key derivation (CryptDeriveKey/BCryptDeriveKey) indicated by API usage."
            )

        if any("aes" in algo.lower() for algo in probable_algos):
            key_transform_patterns.append(
                "AES-based KDF or library KDF is plausible because AES appears as a primary algorithm candidate."
            )

        if (
            "chacha" in const_names
            or "salsa" in const_names
            or any(("chacha" in algo.lower() or "salsa" in algo.lower()) for algo in probable_algos)
        ):
            key_transform_patterns.append(
                "Stream cipher key schedule (ChaCha/Salsa style) using raw key + nonce, possibly with simple XOR/add/rotate mixing."
            )

        if not key_transform_patterns:
            key_transform_patterns.append(
                "No strong KDF evidence yet: key may be used directly from payload_hex or with simple XOR/add/rotate mixing observed in code."
            )

        priority_line = (
            "RAW key priority: payload_hex → memory_forensics.crypto_keys → other possible sources."
        )

        if cryptgenrandom_present:
            direction_line = (
                "CryptGenRandom (or equivalent) is present in API flow: "
                "treat its outputs as potential seeds/IVs for key transformation."
            )
        else:
            direction_line = (
                "No explicit CryptGenRandom detected in hooking logs: "
                "focus on key material from payload_hex and memory_forensics.crypto_keys, "
                "plus IV/nonce values explicitly visible in code and logs."
            )

        # 5) Compose human-readable summary
        lines: List[str] = []
        lines.append("=== Automatic Initial Analysis Summary ===")
        lines.append("")
        lines.append(f"- Hooking logs: {len(hooking_logs)} entries.")
        lines.append(
            f"- Unique crypto-related API functions: "
            f"{', '.join(unique_api_funcs) if unique_api_funcs else 'None detected'}"
        )
        lines.append(f"- payload_hex entries: {num_payloads}, unique hex lengths: {payload_lengths or 'N/A'}.")
        lines.append(f"- memory_forensics.crypto_keys: {len(memory_keys)} candidate key(s) available.")

        if total_aes_keys is not None or total_chacha_keys is not None:
            meta_parts = []
            if total_aes_keys is not None:
                meta_parts.append(f"AES keys detected in memory: {total_aes_keys}")
            if total_chacha_keys is not None:
                meta_parts.append(f"ChaCha20 keys detected in memory: {total_chacha_keys}")
            lines.append("- Memory forensics summary: " + "; ".join(meta_parts) + ".")
        else:
            lines.append("- Memory forensics summary: no detailed key-count metadata provided.")

        lines.append("")
        lines.append(f"- CryptGenRandom (or equivalent) present in API flow: {cryptgenrandom_present}.")
        lines.append("")
        lines.append("1) Most probable algorithm candidates: " + ", ".join(probable_algos) + ".")
        lines.append("2) Expected key-transform patterns:")
        for pat in key_transform_patterns:
            lines.append(f"   - {pat}")
        if algo_hints:
            lines.append("   - Additional static-analysis hints:")
            for h in algo_hints:
                lines.append(f"     * {h}")
        lines.append(f"3) {priority_line}")
        lines.append(f"4) Primary analysis direction: {direction_line}")
        lines.append("")

        return "\n".join(lines)

    def generate_llm_prompt(self) -> str:
        """
        Generate the final LLM prompt with dynamic initial summary.

        Returns:
            Complete LLM prompt string
        """
        initial_summary = self.generate_initial_summary()

        prompt_template = """You are a security researcher performing evidence-based ransomware decryption analysis using the artifact-MCP server.

All analysis MUST:
- Use only artifacts provided via MCP.
- Use only absolute_path values returned by MCP tools for file access (no hard-coded paths).
- Follow the rules defined in the external JSON file "ransomware_rules.json".

Before doing anything else:
1) Read and fully understand "ransomware_rules.json".
2) Summarize the rules in your own words (especially all MUST / MUST NOT constraints).
3) Confirm that you will strictly follow these rules with no exceptions.
4) You may consult publicly available ransomware analysis reports that describe
high-level encryption logic (algorithm, mode, key exchange method, KDF behavior).
However, any such external information MUST be treated as tentative.

You MUST validate every claim from external reports using MCP-derived evidence
(static_analysis, dynamic_analysis, memory_forensics, and IDA-based code tracing).

If an external report's description of the encryption logic contradicts MCP evidence,
you MUST discard the external report's claim and rely solely on MCP artifacts.

External reports may NEVER be used as a source of keys, IVs, KDF parameters,
ECDH secrets, or internal code paths. They may only help form hypotheses that
must then be strictly confirmed or rejected by MCP analysis.


Then:
4) Use the following automatically generated initial analysis summary from aggregated_analysis.json as the global baseline:

<<INITIAL_SUMMARY>>

5) Perform encryption logic analysis, KDF reconstruction, and decryption attempts strictly according to the rules:
   - Define and freeze K (key candidates) and V (IV/nonce candidates) as required.
   - Analyze CryptGenRandom and any KDF/key-transform paths before attempting decryption.
   - If any BIG_NUMBER constants are present, test them as ECDH private scalars as required by the rules.
   - Run up to 5 decryption attempts where ONLY mode and KDF change between attempts, while K and V remain fixed.
   - For each attempt, log all required metadata and results.
   - Decide success or failure using magic-byte and ASCII/entropy criteria.
   - Generate the final HTML report and (on success) the decryption script, following the MCP usage requirements.

Finally:
6) Before producing your final answer, perform a self-check against every rule in "ransomware_rules.json".
   - If any part of your analysis or report violates the rules, you MUST correct it before finalizing.


"""
        return prompt_template.replace("<<INITIAL_SUMMARY>>", initial_summary)
