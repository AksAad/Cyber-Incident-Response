"""
Common utility functions for data processing and validation.
Security-focused with input sanitization and validation.
"""

import re
import hashlib
from datetime import datetime, timezone
from typing import Any, Optional, Dict
from ipaddress import ip_address, IPv4Address, IPv6Address
from config.settings import get_settings

settings = get_settings()


def sanitize_string(text: str, max_length: Optional[int] = None) -> str:
    """
    Sanitize string input to prevent injection attacks.
    Removes control characters and limits length.
    """
    if not isinstance(text, str):
        return str(text)
    
    # Remove control characters except newline and tab
    sanitized = ''.join(char for char in text if char.isprintable() or char in ['\n', '\t'])
    
    # Limit length
    max_len = max_length or settings.max_field_length
    if len(sanitized) > max_len:
        sanitized = sanitized[:max_len] + "...[truncated]"
    
    return sanitized


def parse_timestamp(timestamp_value: Any) -> Optional[datetime]:
    """
    Parse various timestamp formats into datetime object.
    Handles Unix timestamps, ISO format, and common log formats.
    """
    if timestamp_value is None:
        return None
    
    # Already datetime
    if isinstance(timestamp_value, datetime):
        return timestamp_value
    
    # Unix timestamp (seconds or milliseconds)
    if isinstance(timestamp_value, (int, float)):
        try:
            # Try seconds
            if timestamp_value < 1e12:
                return datetime.fromtimestamp(timestamp_value, tz=timezone.utc)
            # Try milliseconds
            else:
                return datetime.fromtimestamp(timestamp_value / 1000, tz=timezone.utc)
        except (ValueError, OSError):
            return None
    
    # String formats
    if isinstance(timestamp_value, str):
        # Remove extra whitespace
        timestamp_str = timestamp_value.strip()
        
        # ISO 8601 format
        iso_formats = [
            "%Y-%m-%dT%H:%M:%S.%fZ",
            "%Y-%m-%dT%H:%M:%SZ",
            "%Y-%m-%dT%H:%M:%S.%f",
            "%Y-%m-%dT%H:%M:%S",
            "%Y-%m-%d %H:%M:%S.%f",
            "%Y-%m-%d %H:%M:%S",
        ]
        
        for fmt in iso_formats:
            try:
                dt = datetime.strptime(timestamp_str, fmt)
                # Add UTC if naive
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return dt
            except ValueError:
                continue
        
        # Common log formats
        try:
            # Syslog format: "Jan 15 14:30:45"
            dt = datetime.strptime(timestamp_str, "%b %d %H:%M:%S")
            # Add current year
            dt = dt.replace(year=datetime.now().year, tzinfo=timezone.utc)
            return dt
        except ValueError:
            pass
    
    return None


def validate_ip_address(ip: str) -> Optional[IPv4Address | IPv6Address]:
    """
    Validate and parse IP address.
    Returns IP object or None if invalid.
    """
    if not ip:
        return None
    
    try:
        return ip_address(ip.strip())
    except ValueError:
        return None


def extract_domain_from_email(email: str) -> Optional[str]:
    """Extract domain from email address."""
    if not email or '@' not in email:
        return None
    
    parts = email.split('@')
    if len(parts) == 2:
        return parts[1].lower()
    
    return None


def compute_hash(data: str, algorithm: str = "sha256") -> str:
    """
    Compute cryptographic hash of data.
    Used for deduplication and fingerprinting.
    """
    if algorithm == "md5":
        h = hashlib.md5()
    elif algorithm == "sha1":
        h = hashlib.sha1()
    elif algorithm == "sha256":
        h = hashlib.sha256()
    else:
        raise ValueError(f"Unsupported hash algorithm: {algorithm}")
    
    h.update(data.encode('utf-8'))
    return h.hexdigest()


def extract_entities(text: str) -> Dict[str, list]:
    """
    Extract security-relevant entities from text using patterns.
    Returns IPs, domains, file paths, hashes, etc.
    """
    entities = {
        "ips": [],
        "domains": [],
        "file_paths": [],
        "hashes": [],
        "urls": []
    }
    
    if not text:
        return entities
    
    # IP addresses (simple pattern)
    ip_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
    entities["ips"] = list(set(re.findall(ip_pattern, text)))
    
    # Domain names
    domain_pattern = r'\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b'
    entities["domains"] = list(set(re.findall(domain_pattern, text.lower())))
    
    # File paths (Windows and Unix)
    file_pattern = r'(?:[A-Za-z]:\\[\w\\\.\-]+|/[\w/\.\-]+)'
    entities["file_paths"] = list(set(re.findall(file_pattern, text)))
    
    # Hashes (MD5, SHA1, SHA256)
    hash_pattern = r'\b[a-fA-F0-9]{32}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{64}\b'
    entities["hashes"] = list(set(re.findall(hash_pattern, text)))
    
    # URLs
    url_pattern = r'https?://[^\s]+'
    entities["urls"] = list(set(re.findall(url_pattern, text)))
    
    return entities


def calculate_entropy(data: str) -> float:
    """
    Calculate Shannon entropy of string.
    High entropy may indicate encrypted/encoded data.
    """
    if not data:
        return 0.0
    
    import math
    from collections import Counter
    
    # Calculate frequency
    counter = Counter(data)
    length = len(data)
    
    # Calculate entropy
    entropy = 0.0
    for count in counter.values():
        probability = count / length
        entropy -= probability * math.log2(probability)
    
    return entropy


def is_private_ip(ip: str) -> bool:
    """Check if IP address is private/internal."""
    try:
        ip_obj = ip_address(ip)
        return ip_obj.is_private
    except ValueError:
        return False


def normalize_username(username: str) -> str:
    #Normalize username for consistent comparison.
    #Handles domain\user, user@domain formats.
    if not username:
        return ""
    
    username = username.lower().strip()
    
    # Remove domain prefix (DOMAIN\user)
    if '\\' in username:
        username = username.split('\\')[-1]
    
    # Remove domain suffix (user@domain)
    if '@' in username:
        username = username.split('@')[0]
    
    return username


def format_bytes(bytes_value: int) -> str:
    """Format bytes into human-readable string."""
    for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
        if bytes_value < 1024.0:
            return f"{bytes_value:.2f} {unit}"
        bytes_value /= 1024.0
    return f"{bytes_value:.2f} PB"


def get_severity_level(score: float) -> str:
    """
    Convert numeric score (0-1) to severity level.
    Used for fidelity score interpretation.
    """
    if score >= 0.9:
        return "CRITICAL"
    elif score >= 0.7:
        return "HIGH"
    elif score >= 0.5:
        return "MEDIUM"
    elif score >= 0.3:
        return "LOW"
    else:
        return "INFO"
