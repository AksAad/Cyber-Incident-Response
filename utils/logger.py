"""
Structured logging system with audit trail capabilities.
All decisions and actions are logged for compliance and forensics.
"""

import sys
from pathlib import Path
from typing import Dict, Any, Optional
from loguru import logger
from config.settings import get_settings

settings = get_settings()


class AuditLogger:
    """
    Specialized audit logger for tracking security decisions.
    Maintains separate audit trail from operational logs.
    """
    
    def __init__(self):
        self.audit_log_path = Path(settings.audit_log_path)
        self.audit_log_path.parent.mkdir(parents=True, exist_ok=True)
        
        # Configure audit logger
        logger.add(
            self.audit_log_path,
            format="{time:YYYY-MM-DD HH:mm:ss.SSS} | AUDIT | {message}",
            rotation=f"{settings.log_rotation_mb} MB",
            retention=f"{settings.log_retention_days} days",
            level="INFO",
            enqueue=True,
            serialize=True  # JSON format for parsing
        )
    
    def log_decision(
        self,
        decision_type: str,
        incident_id: Optional[str],
        details: Dict[str, Any],
        confidence: float
    ):
        """Log a security decision with full context."""
        logger.bind(
            decision_type=decision_type,
            incident_id=incident_id,
            confidence=confidence,
            **details
        ).info(f"Security Decision: {decision_type}")
    
    def log_anomaly_detection(
        self,
        event_id: str,
        anomaly_score: float,
        model: str,
        features: Dict[str, Any]
    ):
        """Log anomaly detection event."""
        logger.bind(
            event_id=event_id,
            anomaly_score=anomaly_score,
            model=model,
            feature_count=len(features)
        ).info(f"Anomaly Detected: score={anomaly_score:.3f}")
    
    def log_incident_correlation(
        self,
        incident_id: str,
        event_ids: list,
        correlation_method: str,
        confidence: float
    ):
        """Log incident correlation action."""
        logger.bind(
            incident_id=incident_id,
            event_count=len(event_ids),
            correlation_method=correlation_method,
            confidence=confidence
        ).info(f"Incident Correlated: {len(event_ids)} events")
    
    def log_playbook_generation(
        self,
        incident_id: str,
        playbook_type: str,
        llm_used: bool,
        step_count: int
    ):
        """Log playbook generation."""
        logger.bind(
            incident_id=incident_id,
            playbook_type=playbook_type,
            llm_used=llm_used,
            step_count=step_count
        ).info(f"Playbook Generated: {step_count} steps")
    
    def log_analyst_action(
        self,
        analyst: str,
        action: str,
        incident_id: str,
        details: Dict[str, Any]
    ):
        """Log analyst actions for accountability."""
        logger.bind(
            analyst=analyst,
            action=action,
            incident_id=incident_id,
            **details
        ).info(f"Analyst Action: {action}")


def setup_logger():
    """
    Configure application-wide logging.
    Separate streams for console, file, and audit.
    """
    
    # Remove default logger
    logger.remove()
    
    # Console output with colors and formatting
    logger.add(
        sys.stdout,
        format="<green>{time:YYYY-MM-DD HH:mm:ss}</green> | <level>{level: <8}</level> | <cyan>{name}</cyan>:<cyan>{function}</cyan> | <level>{message}</level>",
        level=settings.log_level,
        colorize=True,
        enqueue=True
    )
    
    # File output with rotation
    log_file_path = Path(settings.log_file_path)
    log_file_path.parent.mkdir(parents=True, exist_ok=True)
    
    logger.add(
        log_file_path,
        format="{time:YYYY-MM-DD HH:mm:ss.SSS} | {level: <8} | {name}:{function}:{line} | {message}",
        rotation=f"{settings.log_rotation_mb} MB",
        retention=f"{settings.log_retention_days} days",
        level="DEBUG",
        enqueue=True,
        backtrace=True,
        diagnose=True
    )
    
    logger.info("Logging system initialized")
    logger.info(f"Log file: {log_file_path}")
    logger.info(f"Log level: {settings.log_level}")
    
    return logger


# Initialize audit logger
audit_logger = AuditLogger()


def get_logger():
    """Get configured logger instance."""
    return logger


def get_audit_logger() -> AuditLogger:
    """Get audit logger instance."""
    return audit_logger
