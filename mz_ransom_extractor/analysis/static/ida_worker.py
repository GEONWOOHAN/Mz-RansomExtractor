"""
IDA Worker Script - Runs in subprocess to isolate IDA output.

Progress is reported via localhost TCP socket.
stdout/stderr go to IDA output (discarded by parent).
"""

import sys
import os
import json
import socket
import warnings
from pathlib import Path

# Add project root to path for imports
project_root = Path(__file__).parent.parent.parent.parent
if str(project_root) not in sys.path:
    sys.path.insert(0, str(project_root))

# Suppress all warnings
warnings.filterwarnings('ignore')

# Setup IDA environment before any IDA imports
from mz_ransom_extractor.config import setup_ida_environment
setup_ida_environment()

# Socket for progress communication
progress_socket = None


def connect_progress_socket(port: int):
    """Connect to parent's progress socket."""
    global progress_socket
    try:
        progress_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        progress_socket.connect(('127.0.0.1', port))
    except:
        progress_socket = None


def send_progress(step: int, total: int, description: str):
    """Send progress update to parent via socket."""
    if not progress_socket:
        return
    msg = json.dumps({
        'type': 'progress',
        'step': step,
        'total': total,
        'description': description
    }) + '\n'
    try:
        progress_socket.sendall(msg.encode('utf-8'))
    except:
        pass


def send_result(result: dict):
    """Send final result to parent via socket."""
    if not progress_socket:
        return
    msg = json.dumps({
        'type': 'result',
        'data': result
    }) + '\n'
    try:
        progress_socket.sendall(msg.encode('utf-8'))
    except:
        pass


def run_ida_analysis(binary_path: str, output_dir: str, idb_path: str,
                     re_plugins_dir: str, is_x86: bool):
    """
    Run complete IDA analysis with progress reporting via socket.
    """
    result = {
        'success': False,
        'mnemocrypt': None,
        'findcrypt': None,
        'plugins_run': [],
        'error': None
    }

    # Total steps: x86 = 4 (init, mnemocrypt, findcrypt, cleanup), x64 = 3
    total_steps = 4 if is_x86 else 3
    current_step = 0

    try:
        # Step 1: Initialize IDA
        send_progress(current_step, total_steps, "Initializing IDA database...")

        import idapro

        # Remove old IDA paths
        sys.path = [p for p in sys.path if 'IDA Professional 9.1' not in p]

        # Delete existing database
        idb_path_obj = Path(idb_path)
        if idb_path_obj.exists():
            try:
                idb_path_obj.unlink()
            except:
                pass

        # Remove related IDA files
        idb_base = idb_path_obj.stem
        idb_dir = idb_path_obj.parent
        for ext in ['.id0', '.id1', '.id2', '.nam', '.til']:
            related_file = idb_dir / f"{idb_base}{ext}"
            if related_file.exists():
                try:
                    related_file.unlink()
                except:
                    pass

        # Open database
        idapro.open_database(binary_path, run_auto_analysis=True)

        import ida_loader
        ida_loader.save_database(idb_path, 0)

        import idaapi
        idaapi.auto_wait()

        current_step += 1
        send_progress(current_step, total_steps, "IDA database ready")

        # Step 2 (x86 only): Run Mnemocrypt
        if is_x86:
            send_progress(current_step, total_steps, "Running Mnemocrypt plugin...")
            try:
                from mz_ransom_extractor.analysis.static.plugins.mnemocrypt import MnemocryptPlugin

                output_path = Path(output_dir)
                re_plugins_path = Path(re_plugins_dir)

                mnemocrypt = MnemocryptPlugin(output_path, re_plugins_path)
                mnemocrypt_result = mnemocrypt.run()

                if mnemocrypt_result.success:
                    result['mnemocrypt'] = mnemocrypt_result.data
                    result['plugins_run'].append('mnemocrypt')
            except Exception:
                pass

            current_step += 1
            send_progress(current_step, total_steps, "Mnemocrypt complete")

        # Step 3 (or 2 for x64): Run Findcrypt3
        send_progress(current_step, total_steps, "Running Findcrypt3 plugin...")
        try:
            from mz_ransom_extractor.analysis.static.plugins.findcrypt3 import Findcrypt3Plugin

            output_path = Path(output_dir)
            re_plugins_path = Path(re_plugins_dir)

            findcrypt = Findcrypt3Plugin(output_path, re_plugins_path)
            findcrypt_result = findcrypt.run()

            if findcrypt_result.success:
                result['findcrypt'] = findcrypt_result.data
                result['plugins_run'].append('findcrypt3')
        except Exception:
            pass

        current_step += 1
        send_progress(current_step, total_steps, "Findcrypt3 complete")

        # Step 4 (or 3 for x64): Cleanup
        send_progress(current_step, total_steps, "Cleaning up...")
        idapro.close_database()

        current_step += 1
        send_progress(current_step, total_steps, "Complete")

        result['success'] = True

    except Exception as e:
        result['error'] = str(e)

    return result


def main():
    """Entry point when run as subprocess."""
    if len(sys.argv) != 7:
        sys.exit(1)

    binary_path = sys.argv[1]
    output_dir = sys.argv[2]
    idb_path = sys.argv[3]
    re_plugins_dir = sys.argv[4]
    is_x86 = sys.argv[5].lower() == 'true'
    port = int(sys.argv[6])  # Socket port passed from parent

    # Connect to parent's socket
    connect_progress_socket(port)

    result = run_ida_analysis(binary_path, output_dir, idb_path, re_plugins_dir, is_x86)
    send_result(result)

    # Close socket
    if progress_socket:
        try:
            progress_socket.close()
        except:
            pass

    sys.exit(0 if result['success'] else 1)


if __name__ == '__main__':
    main()
