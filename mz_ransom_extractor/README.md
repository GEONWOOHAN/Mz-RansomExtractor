# mz_ransom_extractor Package Structure

Core Python package for the MZ-RansomExtractor pipeline.

## Directory Structure

```
mz_ransom_extractor/
├── __init__.py              # Package entry point, exports main classes
├── __main__.py              # Enables `python -m mz_ransom_extractor`
│
├── app/                     # Application layer
│   ├── cli.py               # Command-line interface
│   ├── pipeline.py          # Main 4-phase pipeline orchestrator
│   └── cleanup.py           # Cleanup utility
│
├── config/                  # Configuration management
│   ├── settings.py          # Global settings (paths, defaults)
│   ├── paths.py             # PathManager for output structure
│   ├── ida_env.py           # IDA Pro environment setup
│   └── logging.py           # Logging configuration
│
├── core/                    # Core abstractions
│   ├── errors.py            # Custom exception classes
│   ├── models.py            # Data models (KeyCandidate, PluginResult, etc.)
│   └── constants.py         # Constants (algorithms, default settings)
│
├── analysis/                # Analysis modules
│   ├── static/              # Static analysis (IDA Pro)
│   │   ├── ida_runner.py    # IDA orchestration (subprocess control)
│   │   ├── ida_worker.py    # IDA worker script (runs in subprocess)
│   │   ├── plugins/         # Plugin wrappers
│   │   │   ├── base.py      # Abstract base plugin
│   │   │   ├── mnemocrypt.py    # Mnemocrypt (x86 only)
│   │   │   └── findcrypt3.py    # FindCrypt3
│   │   └── parsers/         # Output parsers
│   │
│   ├── dynamic/             # Dynamic analysis
│   │   ├── ndjson_parser.py     # NDJSON hooking log parser
│   │   ├── memory_forensics.py  # Memory dump analyzer
│   │   ├── crypto_key_scanner.py    # AES/ChaCha key scanner
│   │   └── native/              # C++ acceleration module
│   │       ├── aes_scanner.cpp
│   │       └── aes_scanner_native.pyd
│   │
│   └── aggregate/           # Artifact aggregation
│       ├── aggregator.py    # Combines static + dynamic results
│       └── file_catalog.py  # Encrypted file cataloging
│
├── decryption/              # Decryption engine
│   ├── algorithms/          # Cipher implementations
│   │   ├── aes_decrypt.py   # AES decryption
│   │   ├── chacha.py        # ChaCha20
│   │   ├── salsa.py         # Salsa20
│   │   ├── HC128_custom.py  # HC-128
│   │   ├── curve.py         # Curve25519
│   │   └── sha.py           # SHA utilities
│   │
│   ├── engine/              # Decryption orchestration
│   │   ├── key_extractor.py     # Extract keys from artifacts
│   │   └── combination_builder.py   # Build (algo, key, iv) combinations
│   │
│   ├── decrypt.py           # Main decryption engine
│   └── utils.py             # Hex decode, validation utilities
│
├── llm/                     # LLM integration
│   ├── orchestrator.py      # LLM analysis coordinator
│   ├── prompt_builder.py    # Build prompts from artifacts
│   └── template_generator.py    # Generate decryption templates
│
└── utils/                   # Shared utilities
    ├── architecture.py      # PE architecture detection (x86/x64)
    └── fs.py                # Safe file/directory operations
```

## Module Responsibilities

### `app/` - Application Layer
Entry points and high-level orchestration.

| File | Role |
|------|------|
| `cli.py` | Parses CLI arguments, initializes pipeline |
| `pipeline.py` | Executes 4-phase analysis (detect -> static -> aggregate -> decrypt) |
| `cleanup.py` | Removes generated files (IDA DBs, cache, output) |

### `config/` - Configuration
Centralized settings and environment setup.

| File | Role |
|------|------|
| `settings.py` | Project paths, default values, global config |
| `ida_env.py` | Sets IDADIR before IDA module imports |
| `paths.py` | Manages output directory structure |
| `logging.py` | Logger configuration |

### `core/` - Core Abstractions
Shared types and constants used across modules.

| File | Role |
|------|------|
| `errors.py` | Exception hierarchy (RansomExtractorError, IDAPluginError, etc.) |
| `models.py` | Data classes (KeyCandidate, IVCandidate, PluginResult, etc.) |
| `constants.py` | Algorithm definitions, crypto signatures, default settings |

### `analysis/` - Analysis Modules

**static/** - IDA Pro integration
| File | Role |
|------|------|
| `ida_runner.py` | Orchestrates IDA via subprocess with socket communication |
| `ida_worker.py` | Runs IDA analysis in subprocess, reports progress via socket |
| `plugins/base.py` | Abstract base for plugin wrappers |
| `plugins/mnemocrypt.py` | ML-based crypto function detection (x86 only) |
| `plugins/findcrypt3.py` | YARA-based crypto constant detection |

**dynamic/** - Dynamic analysis
| File | Role |
|------|------|
| `ndjson_parser.py` | Parses NDJSON hooking logs |
| `memory_forensics.py` | Extracts artifacts from memory dumps |
| `crypto_key_scanner.py` | Scans for AES/ChaCha20 keys |
| `native/` | C++ module for 10-100x faster key scanning |

**aggregate/** - Artifact unification
| File | Role |
|------|------|
| `aggregator.py` | Combines static + dynamic analysis results |
| `file_catalog.py` | Catalogs encrypted files |

### `decryption/` - Decryption Engine

**algorithms/** - Cipher implementations
| File | Algorithm |
|------|-----------|
| `aes_decrypt.py` | AES-128/192/256 (CBC, CTR, GCM, ECB) |
| `chacha.py` | ChaCha20 |
| `salsa.py` | Salsa20 |
| `HC128_custom.py` | HC-128 stream cipher |
| `curve.py` | Curve25519 key exchange |
| `sha.py` | SHA-256/512 utilities |

**engine/** - Orchestration
| File | Role |
|------|------|
| `key_extractor.py` | Extracts key/IV candidates from artifacts |
| `combination_builder.py` | Builds all valid (algo, key, iv) combinations |

### `llm/` - LLM Integration
Prepares data for LLM-assisted analysis.

| File | Role |
|------|------|
| `orchestrator.py` | Coordinates LLM analysis flow |
| `prompt_builder.py` | Generates prompts from analysis artifacts |
| `template_generator.py` | Creates Python decryption templates |

### `utils/` - Shared Utilities

| File | Role |
|------|------|
| `architecture.py` | Detects x86 vs x64 from PE headers |
| `fs.py` | Safe file operations with error handling |

## Pipeline Flow

```
1. Architecture Detection
   utils/architecture.py

2. Static Analysis
   analysis/static/ida_runner.py
   ├── plugins/mnemocrypt.py (x86 only)
   └── plugins/findcrypt3.py

3. Artifact Aggregation
   analysis/aggregate/aggregator.py
   ├── analysis/dynamic/ndjson_parser.py
   └── analysis/dynamic/memory_forensics.py

4. Decryption Analysis
   llm/orchestrator.py
   ├── decryption/engine/key_extractor.py
   └── llm/prompt_builder.py
```
