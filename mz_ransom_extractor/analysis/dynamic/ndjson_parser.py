#!/usr/bin/env python3
"""NDJSON parser handling both standard JSON and newline-delimited JSON formats."""

import json
import re
from typing import Dict, List


class NDJSONParser:
    """Parser for JSON and NDJSON formats with error recovery."""

    @staticmethod
    def parse(content: str, fix_spacing: bool = True) -> Dict:
        """Parse content as JSON or NDJSON, with optional spacing fix."""
        # Fix malformed JSON spacing if requested
        if fix_spacing:
            content = re.sub(r'"\s*:\s+', '": ', content)

        # Try standard JSON first
        try:
            return json.loads(content)
        except json.JSONDecodeError:
            pass

        # Fall back to NDJSON parsing
        try:
            return NDJSONParser._parse_ndjson(content)
        except Exception as e:
            raise ValueError(f"Failed to parse as JSON or NDJSON: {e}")

    @staticmethod
    def _parse_ndjson(content: str) -> Dict:
        """Parse NDJSON content into a merged dictionary."""
        merged_data = {'metadata': {}, 'events': []}
        buffer = []

        for line in content.strip().split('\n'):
            line_stripped = line.strip()

            # Skip empty lines
            if not line_stripped:
                continue

            # Add line to buffer
            buffer.append(line)

            # Try to parse when we see a closing brace
            if line_stripped in ('}', '},'):
                # Try to parse accumulated buffer
                if NDJSONParser._try_parse_buffer(buffer, merged_data):
                    buffer = []
                else:
                    # Try parsing single line
                    if NDJSONParser._try_parse_line(line_stripped, merged_data):
                        buffer = []

        return merged_data

    @staticmethod
    def _try_parse_buffer(buffer: List[str], merged_data: Dict) -> bool:
        """Try to parse accumulated buffer lines as a single JSON object."""
        try:
            json_text = ''.join(buffer).rstrip(',')
            obj = json.loads(json_text)
            NDJSONParser._merge_object(merged_data, obj)
            return True
        except json.JSONDecodeError:
            return False

    @staticmethod
    def _try_parse_line(line: str, merged_data: Dict) -> bool:
        """Try to parse a single line as JSON."""
        try:
            obj = json.loads(line.rstrip(','))
            NDJSONParser._merge_object(merged_data, obj)
            return True
        except json.JSONDecodeError:
            return False

    @staticmethod
    def _merge_object(target: Dict, obj: Dict):
        """Merge a parsed JSON object into the target dictionary."""
        # Merge events array
        if 'events' in obj:
            target['events'].extend(obj['events'])

        # Merge metadata
        if 'metadata' in obj:
            target['metadata'].update(obj['metadata'])

        # Handle metadata-only objects (label, score, time_ms)
        metadata_keys = ['label', 'score', 'time_ms']
        if any(k in obj for k in metadata_keys):
            target['metadata'].update(obj)


def parse_json_or_ndjson(content: str, fix_spacing: bool = True) -> Dict:
    """Convenience function to parse JSON or NDJSON content."""
    return NDJSONParser.parse(content, fix_spacing)
