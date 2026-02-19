# RansomExtractor MCP Server

Unified MCP (Model Context Protocol) server for automated ransomware analysis and decryption, combining RansomExtractor artifact access with IDA Pro reverse engineering capabilities.

## Requirements

- Python 3.12+
- Dependencies: `mcp`, `pycryptodome`
- IDA Pro 9.0+ (for reverse engineering features)

## Installation

### Automatic Installation (Recommended)

```bash
cd RansomExtractor-mcp
pip install mcp pycryptodome
python server.py --install
```

This command automatically:
1. Registers the MCP server to Claude Desktop, Cursor, Claude Code, and Cline
2. Installs `mcp-plugin.py` to IDA Pro plugins folder

Restart your MCP client after installation.

### Manual Installation

**1. Register server to MCP config file**

Claude Code (`~/.claude.json`):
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
macOS/Linux: ~/.idapro/plugins/
```

### Uninstallation

```bash
python server.py --uninstall
```

## Usage

### Running the Server

```bash
# Default run (MCP client starts automatically via stdio)
python server.py

# Specify custom folder paths
python server.py --refer-folder /path/to/referFolder --output-folder /path/to/output

# Change IDA RPC server address (default: 127.0.0.1:13337)
python server.py --ida-rpc http://localhost:13337

# Enable unsafe IDA functions (debugger features)
python server.py --unsafe

# Output MCP config JSON
python server.py --config

# Use HTTP/SSE transport instead of stdio
python server.py --transport http://0.0.0.0:8080
```

### Starting IDA Pro Plugin

1. Open binary in IDA Pro
2. `Edit > Plugins > MCP` or `Ctrl+Alt+M` (`Ctrl+Option+M` on macOS)
3. Plugin starts JSON-RPC server at `localhost:13337`

### Quick Start with Claude

```
Analyze the ransomware using RansomExtractor
```

Claude will automatically:
- Load `aggregated_analysis.json` (all static + dynamic analysis results)
- Read the LLM decryption prompt with instructions
- Extract `payload_hex` from API hooking logs
- Analyze key transformation logic via IDA MCP
- Attempt file decryption

## Available Tools

### Entry Point

| Tool | Description |
|------|-------------|
| `start_ransomware_analysis()` | Main entry point. Loads all analysis artifacts, LLM prompt, and auto-decryption results. Call this first. |

### File Operations

| Tool | Description |
|------|-------------|
| `list_encrypted_files()` | List all encrypted files in `referFolder/EnCryptFile` |
| `get_encrypted_file_path(filename)` | Get absolute path to a single encrypted file |
| `get_all_encrypted_file_paths()` | Get absolute paths to all encrypted files |
| `read_encrypted_file_header(filename, length)` | Read file header to analyze encryption pattern |
| `read_encrypted_file_footer(filename, length)` | Read file footer to check for appended metadata/keys |
| `save_decryption_result(data_hex, output_filename)` | Save decrypted data (hex) to `DecryptedFiles/` |
| `save_decryption_result_from_file(source_path, output_filename)` | Save decrypted file to `DecryptedFiles/` |

### Analysis Tools

| Tool | Description |
|------|-------------|
| `list_refer_folder()` | List all files in referFolder (logs, dumps, encrypted files) |
| `list_output_folder()` | List all files in output folder (analysis results) |
| `analyze_encryption_pattern(filename)` | Infer encryption mode/characteristics (entropy, block alignment, ECB detection) |
| `hex_to_base64(hex_string)` | Convert hex string to base64 |

### Memory Forensics

| Tool | Description |
|------|-------------|
| `list_memory_dumps()` | List all `.dmp` files in referFolder |
| `read_dump_hex(filename, offset, length)` | Read memory dump as hex string (max 4096 bytes) |

### IDA Pro Reverse Engineering

| Tool | Description |
|------|-------------|
| `check_ida_connection()` | Check if IDA plugin is running and connected |
| `decompile_function(address)` | Decompile function at address |
| `disassemble_function(start_address)` | Get assembly code for function |
| `get_xrefs_to(address)` | Get all cross references to address |
| `get_callers(function_address)` | Get all callers of function |
| `get_callees(function_address)` | Get all functions called by function |
| `rename_function(function_address, new_name)` | Rename a function |
| `set_comment(address, comment)` | Set comment at address |
| `list_functions(offset, count)` | List all functions (paginated) |
| `list_strings_filter(offset, count, filter)` | Search strings in binary |
| `list_imports(offset, count)` | List imported symbols |
| And 40+ more | See MCP tool descriptions for full list |

### Templates

| Tool | Description |
|------|-------------|
| `get_template("html_report_success")` | HTML report template for successful decryption |
| `get_template("html_report_failure")` | HTML report template for failed decryption |
| `get_template("success_script")` | Python decryption script template |

## MCP Resources

Resources are automatically available to MCP clients without tool calls:

| URI | Description |
|-----|-------------|
| `ransomware://analysis` | Aggregated analysis JSON (static + dynamic + memory) |
| `ransomware://prompt` | LLM decryption analysis prompt |
| `ransomware://rules` | Ransomware analysis rules |

## Decryption Workflow

```python
# 1. Start analysis (loads all artifacts)
start_ransomware_analysis()

# 2. Get paths to encrypted files
get_all_encrypted_file_paths()

# 3. Extract raw key from API hooking logs
# Check aggregated_analysis.dynamic_analysis.hooking_logs[]
# Look for CryptImportKey, CryptGenKey payload_hex fields

# 4. Analyze key transformation logic via IDA MCP
decompile_function("0x401000")  # Encryption function address

# 5. Derive actual file encryption key
raw_key = bytes.fromhex("1449070d1d17...")  # From payload_hex
actual_key = transform(raw_key)              # Apply discovered transformation

# 6. Decrypt files
with open(encrypted_path, "rb") as f:
    ciphertext = f.read()
plaintext = decrypt(ciphertext, actual_key, iv)

# 7. Save results to DecryptedFiles/
save_decryption_result_from_file(decrypted_path, "original_filename.png")
```

## Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `RANSOM_EXTRACTOR_DIR` | Base directory for the project | Parent of `server.py` |
| `REFER_FOLDER` | Path to referFolder | `<base_dir>/referFolder` |
| `OUTPUT_FOLDER` | Path to output folder | `<base_dir>/output` |

## Architecture

```
RansomExtractor-mcp/
├── server.py          # Unified MCP server (RansomExtractor + IDA proxy)
├── mcp-plugin.py      # IDA Pro JSON-RPC plugin (installed to IDA plugins/)
└── ransomware_rules.json  # Analysis rules
```

The server operates in two modes:
- **RansomExtractor tools**: Direct file access to referFolder and output folder artifacts
- **IDA Pro tools**: Proxied via JSON-RPC to the IDA plugin running inside IDA Pro

IDA Pro tools are auto-generated by parsing `mcp-plugin.py` at startup using AST analysis, ensuring the MCP server always matches the plugin's API.

## License

MIT License
