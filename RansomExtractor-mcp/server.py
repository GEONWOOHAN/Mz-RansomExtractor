#!/usr/bin/env python3
"""
Unified MCP Server for RansomExtractor + IDA Pro

Provides LLM access to:
- referFolder: API hooking logs, memory dumps, encrypted files
- output folder: static analysis results, aggregated artifacts, decryption results
- IDA Pro: reverse engineering functions via JSON-RPC to IDA plugin
"""

import os
import sys
import ast
import json
import math
import shutil
import argparse
import http.client
from pathlib import Path
from glob import glob
from urllib.parse import urlparse
from typing import Annotated, Optional

from mcp.server.fastmcp import FastMCP

# Create unified MCP server
mcp = FastMCP("RansomExtractor", log_level="ERROR")

# ==================== Path Configuration ====================

SCRIPT_DIR = Path(__file__).parent
BASE_DIR = Path(os.environ.get("RANSOM_EXTRACTOR_DIR", SCRIPT_DIR.parent))
REFER_FOLDER = Path(os.environ.get("REFER_FOLDER", BASE_DIR / "referFolder"))
OUTPUT_FOLDER = Path(os.environ.get("OUTPUT_FOLDER", BASE_DIR / "output"))
RULES_PATH = SCRIPT_DIR / "ransomware_rules.json"

# IDA Plugin path
IDA_PLUGIN_PY = os.path.join(SCRIPT_DIR, "mcp-plugin.py")

# ==================== IDA JSON-RPC Configuration ====================

jsonrpc_request_id = 1
ida_host = "127.0.0.1"
ida_port = 13337


def make_jsonrpc_request(method: str, *params):
    """Make a JSON-RPC request to the IDA plugin"""
    global jsonrpc_request_id, ida_host, ida_port
    conn = http.client.HTTPConnection(ida_host, ida_port)
    request = {
        "jsonrpc": "2.0",
        "method": method,
        "params": list(params),
        "id": jsonrpc_request_id,
    }
    jsonrpc_request_id += 1

    try:
        conn.request("POST", "/mcp", json.dumps(request), {
            "Content-Type": "application/json"
        })
        response = conn.getresponse()
        data = json.loads(response.read().decode())

        if "error" in data:
            error = data["error"]
            code = error["code"]
            message = error["message"]
            pretty = f"JSON-RPC error {code}: {message}"
            if "data" in error:
                pretty += "\n" + error["data"]
            raise Exception(pretty)

        result = data["result"]
        if result is None:
            result = "success"
        return result
    except Exception:
        raise
    finally:
        conn.close()


# ==================== IDA Tools Generation (AST Parsing) ====================

class MCPVisitor(ast.NodeVisitor):
    """Parse mcp-plugin.py to extract @jsonrpc functions"""
    def __init__(self):
        self.types: dict[str, ast.ClassDef] = {}
        self.functions: dict[str, ast.FunctionDef] = {}
        self.descriptions: dict[str, str] = {}
        self.unsafe: list[str] = []

    def visit_FunctionDef(self, node):
        for decorator in node.decorator_list:
            if isinstance(decorator, ast.Name):
                if decorator.id == "jsonrpc":
                    for i, arg in enumerate(node.args.args):
                        arg_name = arg.arg
                        arg_type = arg.annotation
                        if arg_type is None:
                            raise Exception(f"Missing argument type for {node.name}.{arg_name}")
                        if isinstance(arg_type, ast.Subscript):
                            assert isinstance(arg_type.value, ast.Name)
                            assert arg_type.value.id == "Annotated"
                            assert isinstance(arg_type.slice, ast.Tuple)
                            assert len(arg_type.slice.elts) == 2
                            annot_type = arg_type.slice.elts[0]
                            annot_description = arg_type.slice.elts[1]
                            assert isinstance(annot_description, ast.Constant)
                            node.args.args[i].annotation = ast.Subscript(
                                value=ast.Name(id="Annotated", ctx=ast.Load()),
                                slice=ast.Tuple(
                                    elts=[
                                    annot_type,
                                    ast.Call(
                                        func=ast.Name(id="Field", ctx=ast.Load()),
                                        args=[],
                                        keywords=[
                                        ast.keyword(
                                            arg="description",
                                            value=annot_description)])],
                                    ctx=ast.Load()),
                                ctx=ast.Load())
                        elif isinstance(arg_type, ast.Name):
                            pass
                        else:
                            raise Exception(f"Unexpected type annotation for {node.name}.{arg_name} -> {type(arg_type)}")

                    body_comment = node.body[0]
                    if isinstance(body_comment, ast.Expr) and isinstance(body_comment.value, ast.Constant):
                        new_body = [body_comment]
                        self.descriptions[node.name] = body_comment.value.value
                    else:
                        new_body = []

                    call_args = [ast.Constant(value=node.name)]
                    for arg in node.args.args:
                        call_args.append(ast.Name(id=arg.arg, ctx=ast.Load()))
                    new_body.append(ast.Return(
                        value=ast.Call(
                            func=ast.Name(id="make_jsonrpc_request", ctx=ast.Load()),
                            args=call_args,
                            keywords=[])))
                    decorator_list = [
                        ast.Call(
                            func=ast.Attribute(
                                value=ast.Name(id="mcp", ctx=ast.Load()),
                                attr="tool",
                                ctx=ast.Load()),
                            args=[],
                            keywords=[]
                        )
                    ]
                    node_nobody = ast.FunctionDef(node.name, node.args, new_body, decorator_list, node.returns, node.type_comment, lineno=node.lineno, col_offset=node.col_offset)
                    assert node.name not in self.functions, f"Duplicate function: {node.name}"
                    self.functions[node.name] = node_nobody
                elif decorator.id == "unsafe":
                    self.unsafe.append(node.name)

    def visit_ClassDef(self, node):
        for base in node.bases:
            if isinstance(base, ast.Name):
                if base.id == "TypedDict":
                    self.types[node.name] = node


# Parse IDA plugin and generate tools
visitor = None
MCP_FUNCTIONS = []
UNSAFE_FUNCTIONS = []
SAFE_FUNCTIONS = []

if os.path.exists(IDA_PLUGIN_PY):
    with open(IDA_PLUGIN_PY, "r", encoding="utf-8") as f:
        code = f.read()
    module = ast.parse(code, IDA_PLUGIN_PY)
    visitor = MCPVisitor()
    visitor.visit(module)

    generated_code = """# NOTE: This file has been automatically generated, do not modify!
import sys
if sys.version_info >= (3, 12):
    from typing import Annotated, Optional, TypedDict, Generic, TypeVar, NotRequired
else:
    from typing_extensions import Annotated, Optional, TypedDict, Generic, TypeVar, NotRequired
from pydantic import Field

T = TypeVar("T")

"""
    for type_def in visitor.types.values():
        generated_code += ast.unparse(type_def)
        generated_code += "\n\n"
    for function in visitor.functions.values():
        generated_code += ast.unparse(function)
        generated_code += "\n\n"

    exec(compile(generated_code, "<generated>", "exec"))

    MCP_FUNCTIONS = ["check_ida_connection"] + list(visitor.functions.keys())
    UNSAFE_FUNCTIONS = visitor.unsafe
    SAFE_FUNCTIONS = [f for f in MCP_FUNCTIONS if f not in UNSAFE_FUNCTIONS]


# ==================== IDA Connection Check ====================

@mcp.tool()
def check_ida_connection() -> str:
    """Check if the IDA plugin is running and connected"""
    try:
        metadata = make_jsonrpc_request("get_metadata")
        return f"Successfully connected to IDA Pro (open file: {metadata['module']})"
    except Exception as e:
        if sys.platform == "darwin":
            shortcut = "Ctrl+Option+M"
        else:
            shortcut = "Ctrl+Alt+M"
        return f"Failed to connect to IDA Pro! Did you run Edit -> Plugins -> MCP ({shortcut}) to start the server?"


# ==================== RansomExtractor Tools ====================

@mcp.tool()
def start_ransomware_analysis() -> str:
    """START HERE: Automatically load analysis artifacts and begin ransomware decryption

    This is the MAIN ENTRY POINT for ransomware analysis.
    Call this tool first when the user asks to analyze ransomware.

    This tool will:
    1. Load aggregated_analysis.json (all static + dynamic artifacts)
    2. Load the LLM decryption prompt with instructions
    3. Return everything you need to start analysis

    After calling this, follow the instructions in the prompt to decrypt files.
    """
    aggregated_path = OUTPUT_FOLDER / "aggregated_analysis.json"
    prompt_path = OUTPUT_FOLDER / "decryption_analysis" / "llm_prompt.txt"
    decrypt_result_path = OUTPUT_FOLDER / "decryption_analysis" / "decrypt_result.json"

    if not aggregated_path.exists():
        return json.dumps({
            "status": "error",
            "message": "Analysis not yet run. Please run: python ransom_extractor.py <binary> referFolder output",
            "aggregated_analysis_path": str(aggregated_path),
            "exists": False
        }, indent=2)

    with open(aggregated_path, 'r', encoding='utf-8') as f:
        aggregated_data = json.load(f)

    prompt_text = ""
    if prompt_path.exists():
        with open(prompt_path, 'r', encoding='utf-8') as f:
            prompt_text = f.read()
    else:
        prompt_text = "LLM prompt not found. Analysis may be incomplete."

    decrypt_result = None
    decrypt_status = "not_run"

    if decrypt_result_path.exists():
        try:
            with open(decrypt_result_path, 'r', encoding='utf-8') as f:
                decrypt_result = json.load(f)
                decrypt_status = decrypt_result.get("status", "unknown")
        except Exception as e:
            decrypt_status = "error_loading"

    next_steps = []

    if decrypt_status == "success":
        next_steps = [
            "IMPORTANT: decrypt.py already succeeded!",
            "1. Review the confirmed decryption parameters in decrypt_py_result below",
            "2. Use IDA MCP to verify the decryption logic in the binary",
            "3. Generate the final HTML report using confirmed parameters",
            "4. Create decryption_success.py script",
            "5. DO NOT attempt additional decryption - it's already done!"
        ]
    elif decrypt_status == "failed":
        next_steps = [
            "decrypt.py attempted automatic decryption but failed",
            "1. Review what decrypt.py already tried in decrypt_py_result below",
            "2. Use IDA MCP to perform deep analysis of encryption logic",
            "3. Identify what decrypt.py missed (custom KDF, non-standard modes, etc.)",
            "4. Attempt manual decryption with new insights",
            "5. DO NOT repeat combinations that decrypt.py already tried!"
        ]
    else:
        next_steps = [
            "1. Review the aggregated_analysis data below",
            "2. Follow the detailed instructions in llm_prompt",
            "3. Extract payload_hex from API hooking logs",
            "4. Use IDA MCP to analyze key transformation logic",
            "5. Derive actual encryption key",
            "6. Decrypt files"
        ]

    result = {
        "status": "success",
        "message": "RansomExtractor analysis loaded successfully!",
        "decrypt_py_status": decrypt_status,
        "next_steps": next_steps,
        "aggregated_analysis": aggregated_data,
        "llm_prompt": prompt_text,
        "quick_summary": {
            "binary": aggregated_data.get("binary_name", "Unknown"),
            "architecture": aggregated_data.get("architecture", "Unknown"),
            "total_encrypted_files": len(aggregated_data.get("encrypted_files", [])),
            "total_api_calls": len(aggregated_data.get("dynamic_analysis", {}).get("hooking_logs", [])),
            "total_memory_dumps": aggregated_data.get("memory_forensics", {}).get("summary", {}).get("total_dumps", 0),
            "total_aes_keys_found": aggregated_data.get("memory_forensics", {}).get("summary", {}).get("total_aes_keys", 0),
            "findcrypt_detections": len(aggregated_data.get("static_analysis", {}).get("findcrypt", [])),
            "karta_libraries": len(aggregated_data.get("static_analysis", {}).get("karta", []))
        }
    }

    if decrypt_result:
        result["decrypt_py_result"] = {
            "status": decrypt_result.get("status"),
            "success": decrypt_result.get("success"),
            "summary": decrypt_result.get("summary"),
            "working_combinations": decrypt_result.get("working_combinations", []),
            "decrypted_files_count": len(decrypt_result.get("decrypted_files", [])),
            "total_combinations_tested": decrypt_result.get("total_combinations_tested", 0)
        }

        if decrypt_result.get("success"):
            result["message"] = "RansomExtractor analysis loaded - decrypt.py SUCCEEDED!"
        else:
            result["message"] = "RansomExtractor analysis loaded - decrypt.py failed, manual analysis needed"

    return json.dumps(result, indent=2, ensure_ascii=False)


@mcp.tool()
def list_refer_folder() -> str:
    """List all files in referFolder (hooking logs, dumps, encrypted files)"""
    if not REFER_FOLDER.exists():
        return f"Error: referFolder not found at {REFER_FOLDER}"

    result = {"files": [], "directories": []}
    for item in REFER_FOLDER.rglob("*"):
        rel_path = str(item.relative_to(REFER_FOLDER)).replace("\\", "/")
        if item.is_file():
            result["files"].append({
                "path": rel_path,
                "size_bytes": item.stat().st_size,
                "extension": item.suffix
            })
        elif item.is_dir():
            result["directories"].append(rel_path)

    return json.dumps(result, indent=2, ensure_ascii=False)


@mcp.tool()
def list_output_folder() -> str:
    """List all files in output folder (analysis results, decryption outputs)"""
    if not OUTPUT_FOLDER.exists():
        return f"Error: output folder not found at {OUTPUT_FOLDER}"

    result = {"files": [], "directories": []}
    for item in OUTPUT_FOLDER.rglob("*"):
        rel_path = str(item.relative_to(OUTPUT_FOLDER)).replace("\\", "/")
        if item.is_file():
            result["files"].append({
                "path": rel_path,
                "size_bytes": item.stat().st_size,
                "extension": item.suffix
            })
        elif item.is_dir():
            result["directories"].append(rel_path)

    return json.dumps(result, indent=2, ensure_ascii=False)


@mcp.tool()
def list_memory_dumps() -> str:
    """List all memory dump files (.dmp) in referFolder"""
    dumps = []
    for dmp in REFER_FOLDER.glob("*.dmp"):
        dumps.append({
            "filename": dmp.name,
            "size_bytes": dmp.stat().st_size,
            "path": str(dmp)
        })
    return json.dumps(dumps, indent=2, ensure_ascii=False)


@mcp.tool()
def read_dump_hex(
    filename: Annotated[str, "Dump filename (e.g., 'mamona_CREATE_1.dmp')"],
    offset: Annotated[int, "Byte offset to start reading"] = 0,
    length: Annotated[int, "Number of bytes to read (max 4096)"] = 256
) -> str:
    """Read memory dump as hex string"""
    filepath = REFER_FOLDER / filename
    if not filepath.exists():
        return f"Error: Dump file not found: {filename}"

    length = min(length, 4096)

    with open(filepath, 'rb') as f:
        f.seek(offset)
        data = f.read(length)

    return json.dumps({
        "filename": filename,
        "offset": offset,
        "length": len(data),
        "hex": data.hex(),
        "ascii": ''.join(chr(b) if 32 <= b < 127 else '.' for b in data)
    }, indent=2)


@mcp.tool()
def list_encrypted_files() -> str:
    """List all encrypted files in referFolder/EnCryptFile"""
    enc_folder = REFER_FOLDER / "EnCryptFile"
    if not enc_folder.exists():
        return "Error: EnCryptFile folder not found"

    files = []
    for f in enc_folder.iterdir():
        if f.is_file() and f.name != ".gitkeep":
            files.append({
                "filename": f.name,
                "size_bytes": f.stat().st_size,
                "extension": f.suffix,
                "original_name": f.stem
            })

    return json.dumps(files, indent=2, ensure_ascii=False)


@mcp.tool()
def read_encrypted_file_header(
    filename: Annotated[str, "Encrypted filename in EnCryptFile folder"],
    length: Annotated[int, "Bytes to read (default 256)"] = 256
) -> str:
    """Read header of encrypted file to analyze encryption pattern"""
    filepath = REFER_FOLDER / "EnCryptFile" / filename
    if not filepath.exists():
        return f"Error: File not found: {filename}"

    with open(filepath, 'rb') as f:
        header = f.read(length)

    return json.dumps({
        "filename": filename,
        "size_bytes": filepath.stat().st_size,
        "header_hex": header.hex(),
        "header_ascii": ''.join(chr(b) if 32 <= b < 127 else '.' for b in header)
    }, indent=2)


@mcp.tool()
def read_encrypted_file_footer(
    filename: Annotated[str, "Encrypted filename in EnCryptFile folder"],
    length: Annotated[int, "Bytes to read from end (default 256)"] = 256
) -> str:
    """Read footer of encrypted file to check for appended metadata/keys

    Many ransomware families append encryption metadata to the end of files:
    - Encryption keys (encrypted with RSA public key)
    - File signatures
    - Custom metadata (original size, filename, etc.)
    - Magic bytes or markers
    """
    filepath = REFER_FOLDER / "EnCryptFile" / filename
    if not filepath.exists():
        return f"Error: File not found: {filename}"

    file_size = filepath.stat().st_size

    if file_size < length:
        with open(filepath, 'rb') as f:
            footer = f.read()
        actual_length = file_size
    else:
        with open(filepath, 'rb') as f:
            f.seek(-length, 2)
            footer = f.read()
        actual_length = length

    return json.dumps({
        "filename": filename,
        "size_bytes": file_size,
        "footer_offset": file_size - actual_length,
        "footer_length": actual_length,
        "footer_hex": footer.hex(),
        "footer_ascii": ''.join(chr(b) if 32 <= b < 127 else '.' for b in footer)
    }, indent=2)


@mcp.tool()
def get_encrypted_file_path(
    filename: Annotated[str, "Encrypted filename in EnCryptFile folder"]
) -> str:
    """Get the full path to an encrypted file for direct access

    Returns the absolute path to the encrypted file.
    Claude can then read it directly with Python's open() function.
    """
    file_path = REFER_FOLDER / "EnCryptFile" / filename

    if not file_path.exists():
        return json.dumps({
            "success": False,
            "error": f"File not found: {filename}"
        }, indent=2)

    return json.dumps({
        "success": True,
        "filename": filename,
        "absolute_path": str(file_path.absolute()),
        "size_bytes": file_path.stat().st_size,
        "message": f"Access the file with: open(r'{file_path.absolute()}', 'rb')"
    }, indent=2)


@mcp.tool()
def get_all_encrypted_file_paths() -> str:
    """Get absolute paths to ALL encrypted files for direct access

    Returns a list of all encrypted files with their absolute paths.
    """
    enc_folder = REFER_FOLDER / "EnCryptFile"
    if not enc_folder.exists():
        return json.dumps({
            "success": False,
            "error": "EnCryptFile folder not found"
        }, indent=2)

    files = []

    for file_path in enc_folder.iterdir():
        if file_path.is_file() and file_path.name != ".gitkeep":
            files.append({
                "filename": file_path.name,
                "absolute_path": str(file_path.absolute()),
                "size_bytes": file_path.stat().st_size
            })

    return json.dumps({
        "success": True,
        "encrypted_files": files,
        "total_files": len(files),
        "encryptfile_directory": str(enc_folder.absolute()),
        "message": f"Found {len(files)} encrypted files. Access them with: open(r'PATH_FROM_LIST', 'rb')"
    }, indent=2)


@mcp.tool()
def save_decryption_result(
    data_hex: Annotated[str, "Decrypted data in hex"],
    output_filename: Annotated[str, "Output filename to save in DecryptedFiles"]
) -> str:
    """Save raw decrypted data to DecryptedFiles folder"""
    output_dir = REFER_FOLDER / "DecryptedFiles"
    output_dir.mkdir(exist_ok=True)

    output_path = output_dir / output_filename

    try:
        data = bytes.fromhex(data_hex)
        with open(output_path, 'wb') as f:
            f.write(data)

        return json.dumps({
            "success": True,
            "output_path": str(output_path),
            "size_bytes": len(data)
        }, indent=2)
    except Exception as e:
        return json.dumps({
            "success": False,
            "error": str(e)
        }, indent=2)


@mcp.tool()
def save_decryption_result_from_file(
    source_path: Annotated[str, "Path to decrypted file in Claude's workspace"],
    output_filename: Annotated[str, "Output filename to save in DecryptedFiles"]
) -> str:
    """Save decrypted file from Claude's workspace to DecryptedFiles folder"""
    source = Path(source_path)
    if not source.exists():
        return json.dumps({
            "success": False,
            "error": f"Source file not found: {source_path}"
        }, indent=2)

    output_dir = REFER_FOLDER / "DecryptedFiles"
    output_dir.mkdir(exist_ok=True)

    output_path = output_dir / output_filename

    try:
        shutil.copy2(source, output_path)

        return json.dumps({
            "success": True,
            "output_path": str(output_path),
            "size_bytes": output_path.stat().st_size,
            "message": f"Decrypted file saved to {output_path}"
        }, indent=2)
    except Exception as e:
        return json.dumps({
            "success": False,
            "error": str(e)
        }, indent=2)


@mcp.tool()
def analyze_encryption_pattern(
    filename: Annotated[str, "Encrypted filename in EnCryptFile folder"]
) -> str:
    """Analyze encrypted file to infer encryption characteristics"""
    filepath = REFER_FOLDER / "EnCryptFile" / filename
    if not filepath.exists():
        return f"Error: File not found: {filename}"

    with open(filepath, 'rb') as f:
        data = f.read()

    size = len(data)

    analysis = {
        "filename": filename,
        "size_bytes": size,
        "block_alignment": {
            "16_byte_aligned": size % 16 == 0,
            "32_byte_aligned": size % 32 == 0,
        },
        "entropy": 0,
        "repeated_blocks": 0,
        "possible_modes": []
    }

    byte_counts = [0] * 256
    for b in data:
        byte_counts[b] += 1

    entropy = 0
    for count in byte_counts:
        if count > 0:
            p = count / size
            entropy -= p * math.log2(p)
    analysis["entropy"] = round(entropy, 2)

    blocks = [data[i:i+16] for i in range(0, len(data) - 15, 16)]
    unique_blocks = len(set(blocks))
    analysis["repeated_blocks"] = len(blocks) - unique_blocks

    if analysis["repeated_blocks"] > 0:
        analysis["possible_modes"].append("ECB (repeated blocks detected)")
    if size % 16 == 0:
        analysis["possible_modes"].append("CBC/ECB (16-byte aligned)")
    if entropy > 7.9:
        analysis["possible_modes"].append("Strong encryption (high entropy)")

    return json.dumps(analysis, indent=2)


@mcp.tool()
def hex_to_base64(
    hex_string: Annotated[str, "Hex string to convert"]
) -> str:
    """Convert hex string to base64"""
    import base64
    try:
        data = bytes.fromhex(hex_string)
        return base64.b64encode(data).decode()
    except Exception as e:
        return f"Error: {e}"


@mcp.tool()
def get_template(
    template_name: Annotated[str, "Template name: 'html_report_success', 'html_report_failure', or 'success_script'"]
) -> str:
    """Get HTML report or success script template for ransomware analysis

    Available templates:
    - 'html_report_success': HTML report for successful decryption
    - 'html_report_failure': HTML report for failed decryption attempts
    - 'success_script': Reference structure for successful decryption script
    """
    if template_name == "html_report_success":
        return _get_html_report_success_template()
    elif template_name == "html_report_failure":
        return _get_html_report_failure_template()
    elif template_name == "success_script":
        return _get_success_script_template()
    else:
        return json.dumps({
            "error": f"Unknown template: {template_name}",
            "available_templates": ["html_report_success", "html_report_failure", "success_script"]
        }, indent=2)


# ==================== Template Functions ====================

def _get_html_report_success_template() -> str:
    """HTML report template for SUCCESSFUL decryption"""
    return '''<!DOCTYPE html>
<html lang="ko">
<head>
    <meta charset="UTF-8">
    <title>{{RANSOMWARE_NAME}} Ransomware Analysis Report</title>
    <style>
        body { font-family: 'Segoe UI', sans-serif; line-height: 1.6; background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); padding: 20px; }
        .container { max-width: 1200px; margin: 0 auto; background: white; border-radius: 15px; box-shadow: 0 20px 60px rgba(0,0,0,0.3); overflow: hidden; }
        .header { background: linear-gradient(135deg, #2ecc71 0%, #27ae60 100%); color: white; padding: 40px; text-align: center; }
        .header h1 { font-size: 2.5em; margin-bottom: 10px; }
        .status-badge { display: inline-block; background: #fff; color: #27ae60; padding: 10px 30px; border-radius: 25px; font-weight: bold; }
        .content { padding: 40px; }
        .section { margin-bottom: 40px; padding: 25px; background: #f8f9fa; border-radius: 10px; border-left: 5px solid #2ecc71; }
        .section h2 { color: #27ae60; margin-bottom: 20px; border-bottom: 2px solid #2ecc71; padding-bottom: 10px; }
        .code-block { background: #2d2d2d; color: #f8f8f2; padding: 20px; border-radius: 8px; overflow-x: auto; font-family: monospace; }
        .info-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 20px; }
        .info-card { background: white; padding: 20px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
        .info-card h4 { color: #2ecc71; margin-bottom: 10px; }
        table { width: 100%; border-collapse: collapse; margin: 20px 0; }
        table th { background: #2ecc71; color: white; padding: 12px; text-align: left; }
        table td { padding: 12px; border-bottom: 1px solid #e0e0e0; }
        .footer { background: #2d2d2d; color: white; padding: 30px; text-align: center; }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>{{RANSOMWARE_NAME}} Ransomware Analysis Report</h1>
            <p>{{HEADER_SUBTITLE}}</p>
            <div class="status-badge">{{STATUS_BADGE_TEXT}}</div>
        </div>
        <div class="content">
            <div class="section">
                <h2>Summary</h2>
                <p>{{EXEC_SUMMARY}}</p>
            </div>
            <div class="section">
                <h2>Technical Details</h2>
                <h3>Encryption Algorithm: {{SYMMETRIC_ALGO_NAME}}</h3>
                <div class="info-grid">
                    <div class="info-card"><h4>Algorithm</h4><p>{{SYMMETRIC_ALGO_DETAILS}}</p></div>
                    <div class="info-card"><h4>KDF</h4><p>{{KDF_ALGOS}}</p></div>
                </div>
            </div>
            <div class="section">
                <h2>Decryption Process</h2>
                <div class="code-block">{{DECRYPTION_FLOW_CODE}}</div>
            </div>
            <div class="section">
                <h2>Results</h2>
                <p>{{CONCLUSION_TEXT}}</p>
            </div>
        </div>
        <div class="footer">
            <p><strong>Analysis Date:</strong> {{ANALYSIS_DATE}}</p>
            <p><strong>Tools Used:</strong> {{TOOLS_USED}}</p>
        </div>
    </div>
</body>
</html>'''


def _get_html_report_failure_template() -> str:
    """HTML report template for FAILED decryption attempts"""
    return '''<!DOCTYPE html>
<html lang="ko">
<head>
    <meta charset="UTF-8">
    <title>{{RANSOMWARE_NAME}} Ransomware Analysis Report</title>
    <style>
        body { font-family: 'Segoe UI', sans-serif; line-height: 1.6; background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); padding: 20px; }
        .container { max-width: 1200px; margin: 0 auto; background: white; border-radius: 15px; box-shadow: 0 20px 60px rgba(0,0,0,0.3); overflow: hidden; }
        .header { background: linear-gradient(135deg, #ff9800 0%, #f57c00 100%); color: white; padding: 40px; text-align: center; }
        .header h1 { font-size: 2.5em; margin-bottom: 10px; }
        .status-badge { display: inline-block; background: #fff; color: #f57c00; padding: 10px 30px; border-radius: 25px; font-weight: bold; }
        .content { padding: 40px; }
        .section { margin-bottom: 40px; padding: 25px; background: #f8f9fa; border-radius: 10px; border-left: 5px solid #ff9800; }
        .section h2 { color: #f57c00; margin-bottom: 20px; border-bottom: 2px solid #ff9800; padding-bottom: 10px; }
        .code-block { background: #2d2d2d; color: #f8f8f2; padding: 20px; border-radius: 8px; overflow-x: auto; font-family: monospace; }
        .error-box { background: #ffebee; border-left: 4px solid #f44336; padding: 15px; margin: 15px 0; border-radius: 4px; }
        .footer { background: #2d2d2d; color: white; padding: 30px; text-align: center; }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>{{RANSOMWARE_NAME}} Ransomware Analysis Report</h1>
            <p>{{HEADER_SUBTITLE}}</p>
            <div class="status-badge">{{STATUS_BADGE_TEXT}}</div>
        </div>
        <div class="content">
            <div class="section">
                <h2>Summary</h2>
                <p>{{EXEC_SUMMARY}}</p>
            </div>
            <div class="section">
                <h2>Attempted Decryption</h2>
                <div class="error-box">
                    <strong>Failure Reasons:</strong>
                    <ul>
                        <li>{{FAILURE_REASON_1}}</li>
                        <li>{{FAILURE_REASON_2}}</li>
                        <li>{{FAILURE_REASON_3}}</li>
                    </ul>
                </div>
            </div>
            <div class="section">
                <h2>Inferred Parameters</h2>
                <p><strong>Algorithm:</strong> {{INFERRED_ALGO}}</p>
                <p><strong>Mode:</strong> {{INFERRED_MODE}}</p>
                <p><strong>KDF:</strong> {{INFERRED_KDF}}</p>
                <p><strong>Confidence:</strong> {{CONFIDENCE_LEVEL}}</p>
            </div>
        </div>
        <div class="footer">
            <p><strong>Analysis Date:</strong> {{ANALYSIS_DATE}}</p>
            <p><strong>Tools Used:</strong> {{TOOLS_USED}}</p>
        </div>
    </div>
</body>
</html>'''


def _get_success_script_template() -> str:
    """Success script template showing structure"""
    return '''#!/usr/bin/env python3
"""
Successful Decryption Script for [Ransomware Name]
Generated by RansomExtractor Pipeline
"""

from Crypto.Cipher import AES
from pathlib import Path
import hashlib

# ===== KEY FROM ANALYSIS =====
RAW_KEY_HEX = "YOUR_KEY_HERE"
RAW_KEY = bytes.fromhex(RAW_KEY_HEX)

# ===== KEY TRANSFORMATION =====
# Apply transformation discovered via IDA analysis
FILE_ENCRYPTION_KEY = hashlib.sha256(RAW_KEY).digest()

# ===== PARAMETERS =====
USE_FILE_IV = True
MODE = AES.MODE_CBC

def decrypt_file(encrypted_path: str, output_path: str):
    with open(encrypted_path, 'rb') as f:
        ciphertext = f.read()

    if USE_FILE_IV:
        iv = ciphertext[:16]
        ciphertext = ciphertext[16:]
    else:
        iv = bytes(16)

    cipher = AES.new(FILE_ENCRYPTION_KEY, MODE, iv)
    plaintext = cipher.decrypt(ciphertext)

    # Remove PKCS7 padding
    padding_length = plaintext[-1]
    plaintext = plaintext[:-padding_length]

    with open(output_path, 'wb') as f:
        f.write(plaintext)

    print(f"Decrypted: {output_path}")

if __name__ == "__main__":
    import sys
    if len(sys.argv) != 3:
        print("Usage: python decrypt.py <encrypted_file> <output_file>")
        sys.exit(1)
    decrypt_file(sys.argv[1], sys.argv[2])
'''


# ==================== MCP Resources ====================

@mcp.resource("ransomware://analysis")
def get_analysis_resource() -> str:
    """RansomExtractor aggregated analysis (auto-loaded by Claude)"""
    aggregated_path = OUTPUT_FOLDER / "aggregated_analysis.json"

    if not aggregated_path.exists():
        return json.dumps({
            "error": "Analysis not yet run",
            "message": "Run: python ransom_extractor.py <binary> referFolder output"
        }, indent=2)

    with open(aggregated_path, 'r', encoding='utf-8') as f:
        data = json.load(f)

    return json.dumps(data, indent=2, ensure_ascii=False)


@mcp.resource("ransomware://rules")
def get_rules_resource() -> str:
    """Strict ransomware analysis rules from ransomware_rules.json"""
    if not RULES_PATH.exists():
        return json.dumps({
            "error": "Rules file not found",
            "message": f"Expected rules at: {str(RULES_PATH)}"
        }, indent=2)

    try:
        with open(RULES_PATH, "r", encoding="utf-8") as f:
            rules = json.load(f)
        return json.dumps(rules, indent=2, ensure_ascii=False)
    except Exception as e:
        return json.dumps({
            "error": "Failed to load rules",
            "message": str(e),
            "path": str(RULES_PATH)
        }, indent=2)


@mcp.resource("ransomware://prompt")
def get_prompt_resource() -> str:
    """LLM decryption analysis prompt (auto-loaded by Claude)"""
    prompt_path = OUTPUT_FOLDER / "decryption_analysis" / "llm_decryption_prompt.txt"

    if not prompt_path.exists():
        return "LLM prompt not generated yet. Run the full analysis pipeline first."

    with open(prompt_path, 'r', encoding='utf-8') as f:
        return f.read()


# ==================== Installation Functions ====================

def get_python_executable():
    """Get the path to the Python executable"""
    venv = os.environ.get("VIRTUAL_ENV")
    if venv:
        if sys.platform == "win32":
            python = os.path.join(venv, "Scripts", "python.exe")
        else:
            python = os.path.join(venv, "bin", "python3")
        if os.path.exists(python):
            return python

    for path in sys.path:
        if sys.platform == "win32":
            path = path.replace("/", "\\")

        split = path.split(os.sep)
        if split[-1].endswith(".zip"):
            path = os.path.dirname(path)
            if sys.platform == "win32":
                python_executable = os.path.join(path, "python.exe")
            else:
                python_executable = os.path.join(path, "..", "bin", "python3")
            python_executable = os.path.abspath(python_executable)

            if os.path.exists(python_executable):
                return python_executable
    return sys.executable


def copy_python_env(env: dict[str, str]):
    """Copy Python environment variables"""
    python_vars = [
        "PYTHONHOME", "PYTHONPATH", "PYTHONSAFEPATH",
        "PYTHONPLATLIBDIR", "PYTHONPYCACHEPREFIX",
        "PYTHONNOUSERSITE", "PYTHONUSERBASE",
    ]
    result = False
    for var in python_vars:
        value = os.environ.get(var)
        if value:
            result = True
            env[var] = value
    return result


def print_mcp_config():
    """Print MCP config JSON"""
    mcp_config = {
        "command": get_python_executable(),
        "args": [__file__],
        "timeout": 1800,
        "disabled": False,
    }
    env = {}
    if copy_python_env(env):
        print(f"[WARNING] Custom Python environment variables detected")
        mcp_config["env"] = env
    print(json.dumps({
        "mcpServers": {
            mcp.name: mcp_config
        }
    }, indent=2))


def install_mcp_servers(*, uninstall=False, quiet=False, env={}):
    """Install MCP server configurations"""
    if sys.platform == "win32":
        configs = {
            "Claude Desktop": (os.path.join(os.getenv("APPDATA"), "Claude"), "claude_desktop_config.json"),
            "Cursor": (os.path.join(os.path.expanduser("~"), ".cursor"), "mcp.json"),
            "Claude Code": (os.path.join(os.path.expanduser("~")), ".claude.json"),
        }
    elif sys.platform == "darwin":
        configs = {
            "Claude Desktop": (os.path.join(os.path.expanduser("~"), "Library", "Application Support", "Claude"), "claude_desktop_config.json"),
            "Cursor": (os.path.join(os.path.expanduser("~"), ".cursor"), "mcp.json"),
            "Claude Code": (os.path.join(os.path.expanduser("~")), ".claude.json"),
        }
    elif sys.platform == "linux":
        configs = {
            "Cursor": (os.path.join(os.path.expanduser("~"), ".cursor"), "mcp.json"),
            "Claude Code": (os.path.join(os.path.expanduser("~")), ".claude.json"),
        }
    else:
        print(f"Unsupported platform: {sys.platform}")
        return

    installed = 0
    for name, (config_dir, config_file) in configs.items():
        config_path = os.path.join(config_dir, config_file)
        if not os.path.exists(config_dir):
            if not quiet:
                print(f"Skipping {name}\n  Config: {config_path} (not found)")
            continue
        if not os.path.exists(config_path):
            config = {}
        else:
            with open(config_path, "r", encoding="utf-8") as f:
                data = f.read().strip()
                if len(data) == 0:
                    config = {}
                else:
                    try:
                        config = json.loads(data)
                    except json.decoder.JSONDecodeError:
                        if not quiet:
                            print(f"Skipping {name}\n  Config: {config_path} (invalid JSON)")
                        continue
        if "mcpServers" not in config:
            config["mcpServers"] = {}
        mcp_servers = config["mcpServers"]

        if uninstall:
            if mcp.name not in mcp_servers:
                if not quiet:
                    print(f"Skipping {name} uninstall\n  Config: {config_path} (not installed)")
                continue
            del mcp_servers[mcp.name]
        else:
            if mcp.name in mcp_servers:
                for key, value in mcp_servers[mcp.name].get("env", {}):
                    env[key] = value
            if copy_python_env(env):
                print(f"[WARNING] Custom Python environment variables detected")
            mcp_servers[mcp.name] = {
                "command": get_python_executable(),
                "args": [__file__],
                "timeout": 1800,
                "disabled": False,
                "autoApprove": SAFE_FUNCTIONS if SAFE_FUNCTIONS else [],
                "alwaysAllow": SAFE_FUNCTIONS if SAFE_FUNCTIONS else [],
            }
            if env:
                mcp_servers[mcp.name]["env"] = env
        with open(config_path, "w", encoding="utf-8") as f:
            json.dump(config, f, indent=2)
        if not quiet:
            action = "Uninstalled" if uninstall else "Installed"
            print(f"{action} {name} MCP server (restart required)\n  Config: {config_path}")
        installed += 1

    if not uninstall and installed == 0:
        print("No MCP servers installed. For unsupported MCP clients, use the following config:\n")
        print_mcp_config()


def install_ida_plugin(*, uninstall: bool = False, quiet: bool = False):
    """Install IDA plugin to IDA Pro plugins folder"""
    if sys.platform == "win32":
        ida_folder = os.path.join(os.getenv("APPDATA"), "Hex-Rays", "IDA Pro")
    else:
        ida_folder = os.path.join(os.path.expanduser("~"), ".idapro")

    free_licenses = glob(os.path.join(ida_folder, "idafree_*.hexlic"))
    if len(free_licenses) > 0:
        print(f"IDA Free does not support plugins. Install IDA Pro instead.")
        return

    ida_plugin_folder = os.path.join(ida_folder, "plugins")
    plugin_destination = os.path.join(ida_plugin_folder, "mcp-plugin.py")

    if uninstall:
        if not os.path.exists(plugin_destination):
            print(f"Skipping IDA plugin uninstall\n  Path: {plugin_destination} (not found)")
            return
        os.remove(plugin_destination)
        if not quiet:
            print(f"Uninstalled IDA plugin\n  Path: {plugin_destination}")
    else:
        if not os.path.exists(ida_plugin_folder):
            os.makedirs(ida_plugin_folder)

        realpath = os.path.realpath(plugin_destination)
        if realpath == IDA_PLUGIN_PY:
            if not quiet:
                print(f"Skipping IDA plugin installation (symlink up to date)\n  Plugin: {realpath}")
        else:
            if os.path.lexists(plugin_destination):
                os.remove(plugin_destination)

            try:
                os.symlink(IDA_PLUGIN_PY, plugin_destination)
            except OSError:
                shutil.copy(IDA_PLUGIN_PY, plugin_destination)

            if not quiet:
                print(f"Installed IDA Pro plugin (IDA restart required)\n  Plugin: {plugin_destination}")


# ==================== Main Entry Point ====================

def main():
    global REFER_FOLDER, OUTPUT_FOLDER, ida_host, ida_port

    parser = argparse.ArgumentParser(description="Unified RansomExtractor + IDA Pro MCP Server")

    # RansomExtractor options
    parser.add_argument("--refer-folder", type=str, help="Path to referFolder")
    parser.add_argument("--output-folder", type=str, help="Path to output folder")

    # IDA options
    parser.add_argument("--ida-rpc", type=str, default=f"http://{ida_host}:{ida_port}",
                        help=f"IDA RPC server (default: http://{ida_host}:{ida_port})")
    parser.add_argument("--unsafe", action="store_true", help="Enable unsafe IDA functions")

    # Installation options
    parser.add_argument("--install", action="store_true", help="Install MCP Server and IDA plugin")
    parser.add_argument("--uninstall", action="store_true", help="Uninstall MCP Server and IDA plugin")
    parser.add_argument("--install-plugin", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--config", action="store_true", help="Generate MCP config JSON")

    # Transport options
    parser.add_argument("--transport", type=str, default="stdio",
                        help="MCP transport protocol (stdio or http://host:port)")

    args = parser.parse_args()

    # Handle folder paths
    if args.refer_folder:
        REFER_FOLDER = Path(args.refer_folder)
    if args.output_folder:
        OUTPUT_FOLDER = Path(args.output_folder)

    # Handle install/uninstall
    if args.install and args.uninstall:
        print("Cannot install and uninstall at the same time")
        return

    if args.install:
        install_ida_plugin()
        install_mcp_servers()
        return

    if args.uninstall:
        install_ida_plugin(uninstall=True)
        install_mcp_servers(uninstall=True)
        return

    if args.install_plugin:
        install_ida_plugin(quiet=True)

    if args.config:
        print_mcp_config()
        return

    # Parse IDA RPC server
    ida_rpc = urlparse(args.ida_rpc)
    if ida_rpc.hostname is None or ida_rpc.port is None:
        raise Exception(f"Invalid IDA RPC server: {args.ida_rpc}")
    ida_host = ida_rpc.hostname
    ida_port = ida_rpc.port

    # Remove unsafe IDA tools if not enabled
    if not args.unsafe and UNSAFE_FUNCTIONS:
        mcp_tools = mcp._tool_manager._tools
        for unsafe in UNSAFE_FUNCTIONS:
            if unsafe in mcp_tools:
                del mcp_tools[unsafe]

    print(f"[RansomExtractor-MCP] referFolder: {REFER_FOLDER.absolute()}", file=sys.stderr)
    print(f"[RansomExtractor-MCP] outputFolder: {OUTPUT_FOLDER.absolute()}", file=sys.stderr)
    print(f"[RansomExtractor-MCP] IDA RPC: {ida_host}:{ida_port}", file=sys.stderr)

    try:
        if args.transport == "stdio":
            mcp.run(transport="stdio")
        else:
            url = urlparse(args.transport)
            if url.hostname is None or url.port is None:
                raise Exception(f"Invalid transport URL: {args.transport}")
            mcp.settings.host = url.hostname
            mcp.settings.port = url.port
            print(f"MCP Server available at http://{mcp.settings.host}:{mcp.settings.port}/sse")
            mcp.settings.log_level = "INFO"
            mcp.run(transport="sse")
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
