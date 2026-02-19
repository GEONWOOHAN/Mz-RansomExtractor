"""
Core Data Models

Dataclasses for representing analysis artifacts, results, and configurations.
"""

from dataclasses import dataclass, field
from typing import List, Dict, Optional, Any
from pathlib import Path
from datetime import datetime


# ============ Static Analysis Models ============

@dataclass
class PluginResult:
    """Result from an IDA Pro plugin."""
    plugin_name: str
    success: bool
    data: Optional[Dict[str, Any]] = None
    error: Optional[str] = None
    timestamp: Optional[str] = None


@dataclass
class StaticAnalysisResult:
    """Consolidated static analysis results."""
    binary_path: str
    binary_name: str
    architecture: str  # "x86" or "x64"
    analysis_timestamp: str
    plugins_run: List[str] = field(default_factory=list)
    mnemocrypt: Optional[Dict] = None
    findcrypt: Optional[Dict] = None

    def to_dict(self) -> Dict:
        """Convert to dictionary for JSON serialization."""
        return {
            'metadata': {
                'binary_path': self.binary_path,
                'binary_name': self.binary_name,
                'architecture': self.architecture,
                'analysis_timestamp': self.analysis_timestamp,
            },
            'plugins_run': self.plugins_run,
            'mnemocrypt': self.mnemocrypt,
            'findcrypt': self.findcrypt,
        }


# ============ Dynamic Analysis Models ============

@dataclass
class HookingEvent:
    """Single API hooking event."""
    api: str
    timestamp: Optional[str] = None
    payload_hex: Optional[str] = None
    args: Optional[Dict] = None
    result: Optional[Any] = None


@dataclass
class HookingLog:
    """API hooking log file."""
    source_file: str
    metadata: Dict = field(default_factory=dict)
    events: List[HookingEvent] = field(default_factory=list)


@dataclass
class MemoryDump:
    """Memory dump metadata."""
    filename: str
    path: str
    size_bytes: int
    dump_type: str  # "process", "heap", "full"


@dataclass
class EncryptedFile:
    """Encrypted file metadata."""
    filename: str
    path: str
    size_bytes: int
    extension: str


# ============ Crypto Key Models ============

@dataclass
class KeyCandidate:
    """Potential encryption key."""
    data: bytes
    source: str  # "CryptGenRandom", "memory_forensics", etc.
    timestamp: Optional[str] = None
    length: int = 0
    api: Optional[str] = None
    raw_key: Optional[bytes] = None
    derivation_chain: Optional[List[str]] = None

    def __post_init__(self):
        if self.length == 0:
            self.length = len(self.data)


@dataclass
class IVCandidate:
    """Potential IV/nonce."""
    data: bytes
    source: str
    timestamp: Optional[str] = None
    length: int = 0
    original_length: Optional[int] = None  # For extended IVs

    def __post_init__(self):
        if self.length == 0:
            self.length = len(self.data)


@dataclass
class DerivationStep:
    """Single step in key derivation chain."""
    step: int
    operation: str  # "sha256", "curve25519", etc.
    input_hex: Optional[str] = None
    output_hex: Optional[str] = None
    success: bool = True
    error: Optional[str] = None
    metadata: Dict = field(default_factory=dict)


# ============ Decryption Models ============

@dataclass
class Combination:
    """Algorithm + Key + IV combination."""
    algorithm: str
    key: KeyCandidate
    iv: IVCandidate
    param: Any  # rounds (int) for stream ciphers, mode (str) for block ciphers


@dataclass
class DecryptionAttempt:
    """Single decryption attempt result."""
    combination: Combination
    success: bool
    file_tested: str
    header_match: Optional[str] = None
    error: Optional[str] = None


@dataclass
class DecryptionResult:
    """Overall decryption result."""
    success: bool
    status: str  # "success", "failed", "timeout", "error"
    timestamp: str
    total_files: int
    decrypted_files: int
    decrypted_file_paths: List[str] = field(default_factory=list)
    working_combinations: List[Dict] = field(default_factory=list)
    total_combinations_tested: int = 0
    error_message: Optional[str] = None

    def to_dict(self) -> Dict:
        """Convert to dictionary for JSON serialization."""
        return {
            'success': self.success,
            'status': self.status,
            'timestamp': self.timestamp,
            'summary': {
                'total_files': self.total_files,
                'decrypted_files': self.decrypted_files,
                'success_rate': f"{self.decrypted_files / max(1, self.total_files) * 100:.1f}%"
            },
            'decrypted_files': self.decrypted_file_paths,
            'working_combinations': self.working_combinations,
            'total_combinations_tested': self.total_combinations_tested,
            'error_message': self.error_message
        }


# ============ Configuration Models ============

@dataclass
class AnalysisConfig:
    """Configuration for analysis pipeline."""
    binary_path: Path
    refer_folder: Path
    output_dir: Path

    # Optional overrides
    ida_timeout: int = 600
    decrypt_timeout: int = 600
    max_derivation_length: int = 3

    def __post_init__(self):
        # Convert to Path objects if strings
        self.binary_path = Path(self.binary_path)
        self.refer_folder = Path(self.refer_folder)
        self.output_dir = Path(self.output_dir)


@dataclass
class PipelineResult:
    """Overall pipeline execution result."""
    success: bool
    phases_completed: List[str] = field(default_factory=list)
    static_analysis: Optional[StaticAnalysisResult] = None
    aggregated_path: Optional[Path] = None
    decryption_prompt_path: Optional[Path] = None
    error: Optional[str] = None
