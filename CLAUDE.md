# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Overview

MZ-RansomExtractor is an automated ransomware analysis and decryption pipeline that combines static analysis (IDA Pro), dynamic analysis (API hooking logs, memory dumps), and LLM-guided decryption via MCP (Model Context Protocol) servers. The goal is to analyze ransomware binaries, extract encryption artifacts, and attempt to decrypt encrypted files.

## Core Pipeline

The analysis follows a 4-phase pipeline orchestrated by `mz_ransom_extractor.app.pipeline`:

1. **Architecture Detection** - Detects if binary is x86 or x64
2. **Static Analysis** - Runs IDA Pro with architecture-specific plugins
3. **Artifact Aggregation** - Combines static, dynamic, and memory forensics data
4. **Decryption Analysis** - LLM analyzes artifacts and attempts decryption

## Key Commands

### Running the Complete Pipeline

```bash
# With package installation
mz-ransom-extractor <binary_path> -r <refer_folder> -o <output_dir>

# Without installation
python -m mz_ransom_extractor <binary_path> -r <refer_folder> -o <output_dir>
```

Example:
```bash
mz-ransom-extractor malware.exe -r ./referFolder -o ./output
```

**Arguments:**
- `binary_path`: Ransomware binary to analyze
- `-r, --refer-folder`: Directory containing dynamic analysis artifacts (hooking logs `*.json`, memory dumps `*.dmp`, encrypted files in `EnCryptFile/`)
- `-o, --output-dir`: Output directory for all results

### Cleanup

Clean all generated files:
```bash
mz-cleanup --all
```

Clean specific components:
```bash
mz-cleanup --output           # Remove output directory only
mz-cleanup --intermediate     # Remove plugin intermediate files
mz-cleanup --cache           # Remove Python cache
mz-cleanup --binary <name>   # Clean files for specific binary
```

Keep output directory:
```bash
mz-cleanup --all --keep-output
```

## Architecture Overview

### Main Components

**`mz_ransom_extractor/app/pipeline.py`** - Main pipeline orchestrator
- Detects binary architecture (x86/x64)
- Runs IDA static analysis with appropriate plugins
- Aggregates all artifacts into unified JSON
- Generates LLM prompt for decryption

**`mz_ransom_extractor/analysis/static/ida_runner.py`** - IDA automation using idalib
- Runs IDA Pro headlessly via subprocess with socket communication
- Executes plugins based on architecture:
  - x86: Mnemocrypt → Findcrypt3
  - x64: Findcrypt3 (Mnemocrypt is x86-only)
- Generates `static_analysis.json`

**`mz_ransom_extractor/analysis/artifact_aggregator.py`** - Artifact unification
- Parses hooking logs (JSON/NDJSON format)
- Catalogs memory dumps with crypto key scanning
- Identifies encrypted files
- Creates `aggregated_analysis.json`

**`mz_ransom_extractor/llm/orchestrator.py`** - LLM integration
- Runs automatic decryption attempts
- Generates LLM prompt with decryption workflow
- Produces decrypt result JSON

**`mz_ransom_extractor/app/cleanup.py`** - Cleanup utility
- Removes output directories
- Cleans IDA databases (`.idb`, `.i64`)
- Removes plugin intermediate files
- Cleans Python cache and build artifacts

### RE Plugins

**Mnemocrypt** (`RE_plugins/mnemocrypt/`)
- Machine learning-based cryptographic function detector for x86
- Uses random forest classifier on assembly mnemonics
- Outputs: `mnemocrypt_predictions.csv`, `immediate_crypto_functions.json`
- Intermediate files stored in `tool/computed_features/`

**FindCrypt3** (`RE_plugins/FindCrypt3/`)
- YARA-based cryptographic constant detector
- Identifies crypto algorithms via byte signatures
- Outputs: `findcrypt_matches.csv`, `findcrypt_tags.json`

**Karta** (`RE_plugins/Karta/`) - DISABLED
- Open-source library identifier (currently not used in pipeline)
- Available in repository but not executed during analysis

## Output Structure

After running the pipeline:

```
output/
├── static_analysis/
│   └── static_analysis.json      # Consolidated plugin results
├── aggregated_analysis.json      # Unified static + dynamic data
└── decryption_analysis/
    ├── llm_prompt.txt            # LLM decryption prompt
    ├── decrypt_result.json       # Automatic decryption attempt results
    └── template_access.md        # MCP template access guide
```

Note: IDA database files are automatically cleaned up after analysis.

## MCP Integration

The project uses a unified MCP server for LLM-assisted analysis:

### RansomExtractor MCP (`RansomExtractor-mcp/`)
- Unified server combining ransomware analysis and IDA Pro reverse engineering
- Installation: `python RansomExtractor-mcp/server.py --install`
- Key tools:
  - `start_ransomware_analysis()` - Load all analysis results
  - `list_encrypted_files()` - List encrypted files
  - `read_dump_hex()` - Read memory dump
  - `decompile_function()` - Decompile function in IDA
  - `get_xrefs_to()` - Get cross references
- See `RansomExtractor-mcp/README.md` for full API

## Common Workflows

### Analyzing a New Ransomware Sample

1. Prepare `referFolder/` with:
   - API hooking logs (`*.json`)
   - Memory dumps (`*.dmp`)
   - Encrypted files in `EnCryptFile/`

2. Run pipeline:
   ```bash
   mz-ransom-extractor malware.exe -r ./referFolder -o ./output
   ```

3. Open project in Claude Code with MCP servers configured

4. Start analysis:
   ```
   Use RansomExtractor to analyze the ransomware
   ```

### Decryption Workflow (via LLM)

1. Load analysis results via MCP
2. Extract crypto keys from hooking logs (`payload_hex` fields)
3. Use IDA MCP to analyze key transformation logic
4. Derive actual encryption keys
5. Copy encrypted files to workspace
6. Decrypt files with derived keys
7. Save results to `DecryptedFiles/`

### Re-running Analysis

Clean previous run and start fresh:
```bash
mz-cleanup --all
mz-ransom-extractor malware.exe -r ./referFolder -o ./output
```

## Important Patterns

### IDA Environment Setup

The `mz_ransom_extractor.config` module sets up IDA Pro environment variables:
- Must be called BEFORE any IDA modules
- Sets `IDADIR` environment variable
- Configures Python paths for idalib

Always use this pattern:
```python
from mz_ransom_extractor.config import setup_ida_environment
setup_ida_environment()
# Now import IDA modules
```

### Handling Malware Code

This repository contains tools for analyzing malware. You can:
- Analyze malware code and explain behavior
- Write reports on malware functionality
- Answer questions about code behavior

You must NOT:
- Improve or augment malware code
- Add features to malicious functionality
- Optimize malicious algorithms

### NDJSON Parsing

Hooking logs may use NDJSON (newline-delimited JSON) format. Use `utils/ndjson_parser.py` for robust parsing:
```python
from ndjson_parser import NDJSONParser
data = NDJSONParser.parse(content, fix_spacing=True)
```

### Memory Analysis

Memory dumps are analyzed for crypto keys during aggregation. Access via:
- `mz_ransom_extractor/analysis/dynamic/memory_forensics.py` for artifact extraction
- `mz_ransom_extractor/analysis/dynamic/crypto_key_scanner.py` for AES/ChaCha key scanning
- RansomExtractor MCP `read_dump_hex()` tool

## File Locations

### Plugin Output Locations

- **Mnemocrypt**: `RE_plugins/mnemocrypt/tool/`
- **FindCrypt3**: `RE_plugins/FindCrypt3/`

### Temporary Files

- IDA databases: `output/static_analysis/*.idb` or `*.i64`
- Features: `RE_plugins/mnemocrypt/tool/computed_features/`
- Python cache: `__pycache__/` directories

### Reference Data

- Encrypted files: `referFolder/EnCryptFile/`
- Decrypted files: `referFolder/DecryptedFiles/`
- Hooking logs: `referFolder/*.json`
- Memory dumps: `referFolder/*.dmp`

## Python Environment

- Python 3.11+ required (for idalib)
- IDA Pro 8.3+ required (9.0 recommended)
- Key dependencies: idapro (idalib), scikit-learn, pandas
- Install MCP servers separately (they have own venvs)

## Architecture-Specific Behavior

**x86 binaries:**
- IDA database: `.idb` format
- Plugins: Mnemocrypt → Findcrypt3
- Mnemocrypt uses pre-trained model for crypto detection

**x64 binaries:**
- IDA database: `.i64` format
- Plugins: Findcrypt3 only (no Mnemocrypt)
- Relies on Findcrypt3 for crypto detection

## Error Handling Notes

- IDA database conversion issues: Always recreate from binary (don't reuse old `.idb`)
- Plugin failures: Check console output for errors
- MCP connection: Ensure servers are running (`ida-pro-mcp --install`)
- Antivirus interference: May need to disable during analysis

## Automatic Decryption

The pipeline automatically attempts decryption using extracted keys:

1. **Key Extraction** - Extracts crypto candidates from hooking logs and memory dumps
2. **Algorithm Detection** - Tries AES (CBC/CTR/GCM/CFB/ECB), ChaCha20, Salsa20, HC-128
3. **Verification** - Validates decryption via magic bytes and ASCII ratio
4. **Results** - Saves to `decrypt_result.json` with working combinations

If automatic decryption fails, LLM can use the generated prompt to attempt manual analysis.
