"""
Configuration management for the offline cyber incident response system.
All settings are designed for secure, offline banking environments.
"""

from typing import List, Dict, Any
from pydantic_settings import BaseSettings
from pydantic import Field
import os


class Settings(BaseSettings):
    """
    Centralized configuration with secure defaults.
    Zero external dependencies - all services run locally.
    """
    
    # === Application ===
    app_name: str = "Offline Cyber Incident Response System"
    version: str = "1.0.0"
    environment: str = "production"
    
    # === Elasticsearch Configuration ===
    elasticsearch_host: str = Field(default="localhost", description="Local Elasticsearch host")
    elasticsearch_port: int = Field(default=9200, description="Elasticsearch port")
    elasticsearch_index_prefix: str = Field(default="cyber_ir", description="Index name prefix")
    elasticsearch_timeout: int = Field(default=30, description="Query timeout in seconds")
    elasticsearch_enabled: bool = Field(default=True, description="Enable Elasticsearch (falls back to in-memory)")
    
    # === Ollama LLM Configuration ===
    ollama_host: str = Field(default="http://localhost:11434", description="Local Ollama API endpoint")
    ollama_model: str = Field(default="llama3", description="Primary LLM model")
    ollama_fallback_models: List[str] = Field(
        default=["mistral", "qwen", "phi"],
        description="Fallback models if primary unavailable"
    )
    ollama_timeout: int = Field(default=60, description="LLM inference timeout")
    ollama_temperature: float = Field(default=0.1, description="LLM temperature (low for determinism)")
    ollama_max_tokens: int = Field(default=2048, description="Max tokens in LLM response")
    llm_enabled: bool = Field(default=True, description="Enable LLM (falls back to rule-based)")
    
    # === Embeddings Configuration ===
    embedding_model: str = Field(
        default="sentence-transformers/all-MiniLM-L6-v2",
        description="Local sentence embedding model"
    )
    embedding_dimension: int = Field(default=384, description="Embedding vector dimension")
    embedding_cache_size: int = Field(default=10000, description="Max cached embeddings")
    
    # === PyOD Anomaly Detection ===
    anomaly_models: List[str] = Field(
        default=["IsolationForest", "COPOD", "ECOD", "HBOS"],
        description="Ensemble of anomaly detection models"
    )
    anomaly_contamination: float = Field(default=0.1, description="Expected anomaly rate")
    anomaly_threshold: float = Field(default=0.7, description="Anomaly score threshold")
    anomaly_ensemble_method: str = Field(default="average", description="Ensemble aggregation: average/max/voting")
    
    # === UEBA Behavioral Analytics ===
    ueba_baseline_window_days: int = Field(default=30, description="Days for building behavior baseline")
    ueba_deviation_threshold: float = Field(default=2.5, description="Std deviations for anomaly")
    ueba_min_events_baseline: int = Field(default=50, description="Min events to establish baseline")
    ueba_peer_group_size: int = Field(default=20, description="Peer group comparison size")
    
    # === Feature Engineering ===
    tsfresh_window_minutes: int = Field(default=60, description="Time window for feature extraction")
    tsfresh_min_events: int = Field(default=10, description="Min events for time-series features")
    
    # === Correlation Engine ===
    correlation_time_window_minutes: int = Field(default=30, description="Temporal correlation window")
    correlation_similarity_threshold: float = Field(default=0.75, description="Embedding similarity threshold")
    correlation_min_events: int = Field(default=2, description="Min events to form incident")
    correlation_max_incident_age_hours: int = Field(default=24, description="Max age for active incidents")
    
    # === Fidelity Scoring Weights ===
    fidelity_weight_anomaly: float = Field(default=0.30, description="Weight for anomaly score")
    fidelity_weight_ueba: float = Field(default=0.25, description="Weight for behavioral deviation")
    fidelity_weight_asset: float = Field(default=0.15, description="Weight for asset criticality")
    fidelity_weight_chain: float = Field(default=0.20, description="Weight for attack chain progression")
    fidelity_weight_rarity: float = Field(default=0.10, description="Weight for event rarity")
    
    # === Asset Criticality ===
    critical_assets: List[str] = Field(
        default=["domain_controller", "authentication_server", "database_server", "payment_gateway"],
        description="Critical asset identifiers"
    )
    high_value_users: List[str] = Field(
        default=["admin", "root", "administrator", "svcadmin"],
        description="High-privilege user patterns"
    )
    
    # === Resource Limits ===
    max_concurrent_analyses: int = Field(default=5, description="Max parallel processing jobs")
    max_memory_mb: int = Field(default=4096, description="Max memory allocation in MB")
    max_log_batch_size: int = Field(default=1000, description="Max logs per batch")
    max_incident_retention_days: int = Field(default=90, description="Incident retention period")
    
    # === Logging & Audit ===
    log_level: str = Field(default="INFO", description="Logging level")
    log_file_path: str = Field(default="logs/system.log", description="Log file location")
    audit_log_path: str = Field(default="logs/audit.log", description="Audit log location")
    log_rotation_mb: int = Field(default=100, description="Log rotation size")
    log_retention_days: int = Field(default=365, description="Log retention period")
    
    # === Security ===
    enable_network_check: bool = Field(default=True, description="Verify no outbound connections")
    sanitize_logs: bool = Field(default=True, description="Sanitize potentially malicious log content")
    max_field_length: int = Field(default=10000, description="Max field length for sanitization")
    
    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"
        case_sensitive = False
    
    def get_elasticsearch_url(self) -> str:
        """Get full Elasticsearch URL."""
        return f"http://{self.elasticsearch_host}:{self.elasticsearch_port}"
    
    def get_ollama_url(self) -> str:
        """Get Ollama API URL."""
        return self.ollama_host
    
    def get_index_name(self, index_type: str) -> str:
        """Generate index name with prefix."""
        return f"{self.elasticsearch_index_prefix}_{index_type}"
    
    def validate_offline_mode(self) -> Dict[str, Any]:
        """
        Validate that all services point to localhost.
        Banking environments require zero external network access.
        """
        issues = []
        
        # Check Elasticsearch is local
        if self.elasticsearch_host not in ["localhost", "127.0.0.1", "0.0.0.0"]:
            issues.append(f"Elasticsearch host '{self.elasticsearch_host}' is not localhost")
        
        # Check Ollama is local
        if "localhost" not in self.ollama_host and "127.0.0.1" not in self.ollama_host:
            issues.append(f"Ollama host '{self.ollama_host}' is not localhost")
        
        return {
            "is_offline": len(issues) == 0,
            "issues": issues
        }


# Global settings instance
settings = Settings()


def get_settings() -> Settings:
    """Get application settings singleton."""
    return settings
