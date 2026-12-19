# Ransomware-Decryption-Tools

Automated ransomware analysis and decryption pipeline combining static analysis (IDA Pro), dynamic analysis (API hooking logs, memory dumps), and LLM-guided decryption.

## Requirements

- Python 3.12+
- IDA Pro 9.0+ (with idalib)
- Dependencies: pycryptodome, pandas, scikit-learn

## Installation

### Method 1: Package Installation (Recommended)

```bash
cd MZ-RansomExtractor
pip install -e .
```

After installation, CLI commands are available:

```bash
# Set IDA Pro installation path (first-time setup)
mz-set-ida "[your IDA Pro Path]"

# Run analysis pipeline
1. mz-ransom-extractor <binary> -r <refer_folder> -o <output_dir>
2. mz-ransom-extractor <binary>

# Cleanup generated files
mz-cleanup --all
mz-cleanup --cache
mz-cleanup --output
```

### Method 2: Direct Module Execution

Without package installation, run as Python module:

```bash
cd MZ-RansomExtractor

# Run analysis pipeline
python -m mz_ransom_extractor <binary> -r <refer_folder> -o <output_dir>

# Cleanup
python -m mz_ransom_extractor.app.cleanup --all
```

### Uninstallation

```bash
# Remove package
pip uninstall mz-ransom-extractor
```

## Configuration

### IDA Pro Path Setup

Before running the pipeline, set your IDA Pro installation path:

```bash
mz-set-ida "C:\Program Files\IDA Professional 9.0"
```

The path is saved to `%APPDATA%\Hex-Rays\IDA Pro\ida-config.json` and applied automatically on every run. This only needs to be done once per machine.

If IDA is installed at the default location (`C:\Program Files\IDA Professional 9.0`), this step can be skipped.

## Usage

### Basic Usage

```bash
# With package installation
mz-ransom-extractor malware.exe

# Without installation
python -m mz_ransom_extractor malware.exe
```

### Full Options

```bash
mz-ransom-extractor <binary> [options]

Arguments:
  binary                    Path to ransomware binary

Options:
  -r, --refer-folder PATH   Reference folder with hooking logs, memory dumps
                            (default: ./referFolder)
  -o, --output-dir PATH     Output directory for results
                            (default: ./output)
  --re-plugins-dir PATH     RE_plugins directory path
```

### Example

```bash
# Prepare reference folder
referFolder/
├── hooking_log.json     # API hooking logs
├── memory.dmp           # Memory dumps
└── EnCryptFile/         # Encrypted files
    └── encrypted.txt

# Run analysis
mz-ransom-extractor malware.exe -r ./referFolder -o ./output
```

### Cleanup

```bash
# Clean all generated files
mz-cleanup --all

# Clean specific components
mz-cleanup --output          # Output directory only
mz-cleanup --cache           # Python cache only
mz-cleanup --intermediate    # Plugin intermediate files
mz-cleanup --binary <name>   # Files for specific binary

# Keep output when cleaning
mz-cleanup --all --keep-output
```

## Output Structure

```
output/
├── static_analysis/
│   └── static_analysis.json
├── aggregated_analysis.json
└── decryption_analysis/
    ├── llm_prompt.txt
    ├── decrypt_result.json
    └── template_access.md
```

## Project Structure

```
MZ-RansomExtractor/
├── mz_ransom_extractor/    # Main package (see mz_ransom_extractor/README.md)
├── RE_plugins/             # IDA Pro plugins (Mnemocrypt, FindCrypt3)
├── RansomExtractor-mcp/    # Unified MCP server (RansomExtractor + IDA Pro)
│   ├── server.py           # MCP server main
│   └── mcp-plugin.py       # IDA Pro plugin
├── referFolder/            # Reference data (hooking logs, dumps, encrypted files)
└── pyproject.toml          # Package configuration
```

## MCP Integration

Use MCP (Model Context Protocol) server to access ransomware analysis and IDA Pro reverse engineering features from Claude/Cursor.

### Automatic Installation (Recommended)

```bash
cd RansomExtractor-mcp
python server.py --install
```

This command automatically:
1. Registers server to MCP settings of Claude Desktop, Cursor, and Claude Code
2. Installs `mcp-plugin.py` to IDA Pro plugins folder

Restart Claude/Cursor after installation.

### Manual Installation

**1. Register server to MCP config file**

Cursor (`~/.cursor/mcp.json`):
```json
{
  "mcpServers": {
    "RansomExtractor": {
      "command": "python",
      "args": ["/path/to/MZ-RansomExtractor/RansomExtractor-mcp/server.py"]
    }
  }
}
```

Claude Desktop (`%APPDATA%/Claude/claude_desktop_config.json`):
```json
{
  "mcpServers": {
    "RansomExtractor": {
      "command": "python",
      "args": ["/path/to/MZ-RansomExtractor/RansomExtractor-mcp/server.py"]
    }
  }
}
```

**2. Install IDA Pro plugin**

Copy `mcp-plugin.py` to IDA plugins folder:
```
Windows: %APPDATA%\Hex-Rays\IDA Pro\plugins\
```

### Usage

**MCP server options:**
```bash
# Default run (MCP client runs automatically)
python server.py

# Specify folder paths
python server.py --refer-folder ./referFolder --output-folder ./output

# Change IDA RPC server (default: 127.0.0.1:13337)
python server.py --ida-rpc http://localhost:13337

# Enable unsafe IDA functions (debugger features)
python server.py --unsafe

# Output MCP config JSON
python server.py --config

# Uninstall
python server.py --uninstall
```

**Start MCP plugin in IDA Pro:**
1. Open binary in IDA Pro
2. `Edit → Plugins → MCP` or `Ctrl+Alt+M`
3. Plugin starts JSON-RPC server at `localhost:13337`

### Available Tools

**RansomExtractor Tools:**
- `start_ransomware_analysis` - Entry point for analysis
- `list_encrypted_files` - List encrypted files
- `read_dump_hex` - Read memory dump
- `analyze_encryption_pattern` - Analyze encryption pattern
- `save_decryption_result` - Save decryption result

**IDA Pro Tools:**
- `check_ida_connection` - Check IDA connection
- `decompile_function` - Decompile function
- `disassemble_function` - Disassemble function
- `get_xrefs_to` - Get cross references
- `rename_function` - Rename function
- `set_comment` - Add comment
- And 50+ more

### Dependencies

```bash
pip install mcp pycryptodome
```

## License

MIT License
