"""
Multi-format log parser with automatic format detection.
Supports JSON, CSV, syslog, and plaintext with defensive parsing.
"""

import json
import csv
import re
from typing import Dict, Any, List, Optional
from io import StringIO
from datetime import datetime
from utils.logger import get_logger
from utils.helpers import sanitize_string, parse_timestamp

logger = get_logger()


class LogParser:
    """
    Universal log parser with format auto-detection.
    Defensive parsing prevents malformed logs from crashing the system.
    """
    
    def __init__(self):
        self.syslog_pattern = re.compile(
            r'^(?P<timestamp>\w+\s+\d+\s+\d+:\d+:\d+)\s+'
            r'(?P<host>\S+)\s+'
            r'(?P<process>\S+?)(?:\[(?P<pid>\d+)\])?:\s+'
            r'(?P<message>.*)$'
        )
    
    def parse_line(self, line: str) -> Optional[Dict[str, Any]]:
        """
        Parse a single log line with auto-detection.
        Returns None if unable to parse.
        """
        if not line or not line.strip():
            return None
        
        line = line.strip()
        
        # Try JSON first
        parsed = self._try_json(line)
        if parsed:
            return parsed
        
        # Try syslog format
        parsed = self._try_syslog(line)
        if parsed:
            return parsed
        
        # Try key=value format
        parsed = self._try_key_value(line)
        if parsed:
            return parsed
        
        # Fallback: treat as plaintext message
        return {
            "message": sanitize_string(line),
            "raw_log": line,
            "log_format": "plaintext"
        }
    
    def _try_json(self, line: str) -> Optional[Dict[str, Any]]:
        """Try parsing as JSON."""
        try:
            data = json.loads(line)
            if isinstance(data, dict):
                data['raw_log'] = line
                data['log_format'] = 'json'
                return data
        except (json.JSONDecodeError, ValueError):
            pass
        return None
    
    def _try_syslog(self, line: str) -> Optional[Dict[str, Any]]:
        """Try parsing as syslog format."""
        match = self.syslog_pattern.match(line)
        if match:
            data = match.groupdict()
            return {
                "timestamp": data.get('timestamp'),
                "host": data.get('host'),
                "process": data.get('process'),
                "pid": data.get('pid'),
                "message": sanitize_string(data.get('message', '')),
                "raw_log": line,
                "log_format": "syslog"
            }
        return None
    
    def _try_key_value(self, line: str) -> Optional[Dict[str, Any]]:
        """Try parsing as key=value pairs."""
        # Pattern: key1=value1 key2="value with spaces" key3=value3
        pattern = r'(\w+)=(?:"([^"]*)"|(\S+))'
        matches = re.findall(pattern, line)
        
        if len(matches) >= 2:  # At least 2 key-value pairs
            data = {}
            for key, quoted_val, unquoted_val in matches:
                value = quoted_val if quoted_val else unquoted_val
                data[key] = sanitize_string(value)
            
            data['raw_log'] = line
            data['log_format'] = 'key_value'
            return data
        
        return None
    
    def parse_csv_file(self, file_path: str) -> List[Dict[str, Any]]:
        """Parse CSV file with header row."""
        results = []
        
        try:
            with open(file_path, 'r', encoding='utf-8', errors='replace') as f:
                # Auto-detect delimiter
                sample = f.read(1024)
                f.seek(0)
                
                sniffer = csv.Sniffer()
                try:
                    dialect = sniffer.sniff(sample)
                except csv.Error:
                    dialect = csv.excel  # Default
                
                reader = csv.DictReader(f, dialect=dialect)
                
                for row_num, row in enumerate(reader, start=1):
                    if row_num > 100000:  # Safety limit
                        logger.warning(f"CSV file exceeds 100k rows, truncating")
                        break
                    
                    # Sanitize all values
                    sanitized_row = {
                        k: sanitize_string(v) if v else None
                        for k, v in row.items()
                    }
                    sanitized_row['log_format'] = 'csv'
                    sanitized_row['raw_log'] = str(row)
                    
                    results.append(sanitized_row)
            
            logger.info(f"Parsed {len(results)} rows from CSV file")
            
        except Exception as e:
            logger.error(f"CSV parsing failed: {e}")
        
        return results
    
    def parse_json_file(self, file_path: str) -> List[Dict[str, Any]]:
        """Parse JSON or JSONL file."""
        results = []
        
        try:
            with open(file_path, 'r', encoding='utf-8', errors='replace') as f:
                content = f.read()
                
                # Try parsing as JSON array
                try:
                    data = json.loads(content)
                    if isinstance(data, list):
                        for item in data:
                            if isinstance(item, dict):
                                item['log_format'] = 'json'
                                item['raw_log'] = json.dumps(item)
                                results.append(item)
                    elif isinstance(data, dict):
                        data['log_format'] = 'json'
                        data['raw_log'] = content
                        results.append(data)
                    
                    logger.info(f"Parsed {len(results)} records from JSON file")
                    return results
                    
                except json.JSONDecodeError:
                    pass
                
                # Try parsing as JSONL (one JSON per line)
                for line_num, line in enumerate(content.split('\n'), start=1):
                    if not line.strip():
                        continue
                    
                    try:
                        data = json.loads(line)
                        if isinstance(data, dict):
                            data['log_format'] = 'jsonl'
                            data['raw_log'] = line
                            results.append(data)
                    except json.JSONDecodeError:
                        logger.warning(f"Invalid JSON at line {line_num}")
                        continue
                
                logger.info(f"Parsed {len(results)} records from JSONL file")
                
        except Exception as e:
            logger.error(f"JSON file parsing failed: {e}")
        
        return results
    
    def parse_text_file(self, file_path: str) -> List[Dict[str, Any]]:
        """Parse plaintext/syslog file line by line."""
        results = []
        
        try:
            with open(file_path, 'r', encoding='utf-8', errors='replace') as f:
                for line_num, line in enumerate(f, start=1):
                    if line_num > 100000:  # Safety limit
                        logger.warning(f"Text file exceeds 100k lines, truncating")
                        break
                    
                    parsed = self.parse_line(line)
                    if parsed:
                        parsed['line_number'] = line_num
                        results.append(parsed)
            
            logger.info(f"Parsed {len(results)} lines from text file")
            
        except Exception as e:
            logger.error(f"Text file parsing failed: {e}")
        
        return results
    
    def parse_file(self, file_path: str) -> List[Dict[str, Any]]:
        """
        Auto-detect and parse any supported file format.
        Returns list of parsed log dictionaries.
        """
        logger.info(f"Parsing file: {file_path}")
        
        # Detect format by extension
        if file_path.endswith('.json') or file_path.endswith('.jsonl'):
            return self.parse_json_file(file_path)
        elif file_path.endswith('.csv'):
            return self.parse_csv_file(file_path)
        else:
            # Try text/syslog
            return self.parse_text_file(file_path)


def get_parser() -> LogParser:
    """Get log parser instance."""
    return LogParser()
