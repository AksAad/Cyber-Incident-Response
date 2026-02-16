"""
Log normalizer - converts parsed logs into unified schema.
Ensures consistent field names and types across all log sources.
"""

from typing import Dict, Any, Optional
from datetime import datetime, timezone
from utils.logger import get_logger
from utils.helpers import (
    parse_timestamp, validate_ip_address, sanitize_string,
    extract_entities, normalize_username
)

logger = get_logger()


class LogNormalizer:
    """
    Normalizes parsed logs into unified schema for consistent processing.
    Standard fields: timestamp, source, event_type, severity, user, host, ip, action, message
    """
    
    # Field mappings for common log formats
    FIELD_MAPPINGS = {
        # Timestamp fields
        'timestamp': ['timestamp', 'time', '@timestamp', 'datetime', 'date', 'event_time', 'eventtime'],
        
        # Source/origin fields
        'source': ['source', 'log_source', 'source_name', 'logger', 'facility'],
        
        # Event type fields
        'event_type': ['event_type', 'eventtype', 'type', 'event', 'category', 'event_category'],
        
        # Severity fields
        'severity': ['severity', 'level', 'log_level', 'priority', 'criticality'],
        
        # User fields
        'user': ['user', 'username', 'account', 'uid', 'user_id', 'userid', 'subject_user'],
        
        # Host fields
        'host': ['host', 'hostname', 'computer', 'device', 'server', 'workstation'],
        
        # IP address fields
        'ip': ['ip', 'ip_address', 'src_ip', 'source_ip', 'client_ip', 'remote_addr'],
        
        # Action fields
        'action': ['action', 'activity', 'operation', 'command', 'method'],
        
        # Message fields
        'message': ['message', 'msg', 'description', 'details', 'event_data']
    }
    
    # Severity normalization
    SEVERITY_MAPPING = {
        'emergency': 'CRITICAL',
        'emerg': 'CRITICAL',
        'alert': 'CRITICAL',
        'critical': 'CRITICAL',
        'crit': 'CRITICAL',
        'error': 'HIGH',
        'err': 'HIGH',
        'warning': 'MEDIUM',
        'warn': 'MEDIUM',
        'notice': 'LOW',
        'informational': 'INFO',
        'info': 'INFO',
        'debug': 'INFO',
        'trace': 'INFO'
    }
    
    def normalize(self, parsed_log: Dict[str, Any]) -> Dict[str, Any]:
        """
        Normalize a parsed log into unified schema.
        Returns normalized log with standard fields.
        """
        normalized = {
            'timestamp': self._extract_timestamp(parsed_log),
            'source': self._extract_field(parsed_log, 'source') or 'unknown',
            'event_type': self._extract_field(parsed_log, 'event_type') or 'unknown',
            'severity': self._normalize_severity(parsed_log),
            'user': self._extract_user(parsed_log),
            'host': self._extract_field(parsed_log, 'host'),
            'ip': self._extract_ip(parsed_log),
            'action': self._extract_field(parsed_log, 'action'),
            'message': self._extract_message(parsed_log),
            'raw_log': parsed_log.get('raw_log', str(parsed_log)),
            'log_format': parsed_log.get('log_format', 'unknown'),
            'normalized': True,
            'ingestion_time': datetime.now(timezone.utc).isoformat()
        }
        
        # Extract entities from message
        if normalized['message']:
            entities = extract_entities(normalized['message'])
            normalized['entities'] = entities
        
        # Preserve additional fields
        normalized['additional_fields'] = self._extract_additional_fields(parsed_log)
        
        return normalized
    
    def _extract_field(self, log: Dict[str, Any], field_name: str) -> Optional[str]:
        """Extract field using mapping table."""
        possible_names = self.FIELD_MAPPINGS.get(field_name, [field_name])
        
        for name in possible_names:
            value = log.get(name)
            if value:
                return sanitize_string(str(value))
        
        return None
    
    def _extract_timestamp(self, log: Dict[str, Any]) -> str:
        """Extract and normalize timestamp."""
        # Try mapped field names
        for field_name in self.FIELD_MAPPINGS['timestamp']:
            value = log.get(field_name)
            if value:
                dt = parse_timestamp(value)
                if dt:
                    return dt.isoformat()
        
        # Fallback to current time
        logger.warning(f"No valid timestamp found in log, using current time")
        return datetime.now(timezone.utc).isoformat()
    
    def _extract_user(self, log: Dict[str, Any]) -> Optional[str]:
        """Extract and normalize username."""
        user = self._extract_field(log, 'user')
        if user:
            return normalize_username(user)
        return None
    
    def _extract_ip(self, log: Dict[str, Any]) -> Optional[str]:
        """Extract and validate IP address."""
        ip_str = self._extract_field(log, 'ip')
        if ip_str:
            ip_obj = validate_ip_address(ip_str)
            if ip_obj:
                return str(ip_obj)
        return None
    
    def _extract_message(self, log: Dict[str, Any]) -> str:
        """Extract message content."""
        message = self._extract_field(log, 'message')
        if message:
            return message
        
        # Fallback: concatenate all text fields
        text_parts = []
        for key, value in log.items():
            if isinstance(value, str) and key not in ['raw_log', 'log_format']:
                text_parts.append(f"{key}={value}")
        
        return " ".join(text_parts) if text_parts else "No message"
    
    def _normalize_severity(self, log: Dict[str, Any]) -> str:
        """Normalize severity to standard levels."""
        severity = self._extract_field(log, 'severity')
        
        if not severity:
            return 'INFO'
        
        severity_lower = severity.lower()
        
        # Direct mapping
        if severity_lower in self.SEVERITY_MAPPING:
            return self.SEVERITY_MAPPING[severity_lower]
        
        # Numeric levels (syslog-style)
        if severity.isdigit():
            level = int(severity)
            if level <= 2:
                return 'CRITICAL'
            elif level <= 3:
                return 'HIGH'
            elif level == 4:
                return 'MEDIUM'
            elif level <= 5:
                return 'LOW'
            else:
                return 'INFO'
        
        # Default
        return 'INFO'
    
    def _extract_additional_fields(self, log: Dict[str, Any]) -> Dict[str, Any]:
        """Extract fields not in standard schema for preservation."""
        standard_fields = set()
        for field_list in self.FIELD_MAPPINGS.values():
            standard_fields.update(field_list)
        
        standard_fields.update(['raw_log', 'log_format', 'line_number'])
        
        additional = {}
        for key, value in log.items():
            if key not in standard_fields:
                additional[key] = value
        
        return additional
    
    def batch_normalize(self, parsed_logs: list) -> list:
        """Normalize a batch of logs."""
        normalized_logs = []
        
        for log in parsed_logs:
            try:
                normalized = self.normalize(log)
                normalized_logs.append(normalized)
            except Exception as e:
                logger.error(f"Failed to normalize log: {e}")
                logger.debug(f"Problematic log: {log}")
        
        logger.info(f"Normalized {len(normalized_logs)}/{len(parsed_logs)} logs")
        
        return normalized_logs


def get_normalizer() -> LogNormalizer:
    """Get log normalizer instance."""
    return LogNormalizer()
