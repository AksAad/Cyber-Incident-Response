"""
Anomaly detection using PyOD ensemble models.
Detects unusual patterns in security events for incident identification.
"""

import numpy as np
import pandas as pd
from typing import List, Dict, Any, Tuple
from pyod.models.iforest import IForest
from pyod.models.copod import COPOD
from pyod.models.ecod import ECOD
from pyod.models.hbos import HBOS
from sklearn.preprocessing import StandardScaler
from config.settings import get_settings
from utils.logger import get_logger, get_audit_logger

settings = get_settings()
logger = get_logger()
audit_logger = get_audit_logger()


class AnomalyDetector:
    """
    Ensemble anomaly detection using multiple PyOD models.
    Provides explainable anomaly scores and feature contributions.
    """
    
    def __init__(self):
        self.models = {}
        self.scaler = StandardScaler()
        self.feature_names = []
        self.contamination = settings.anomaly_contamination
        
        # Initialize ensemble models
        self._initialize_models()
    
    def _initialize_models(self):
        """Initialize PyOD models for ensemble."""
        logger.info("Initializing anomaly detection models")
        
        model_configs = {
            'IsolationForest': IForest(
                n_estimators=100,
                contamination=self.contamination,
                random_state=42
            ),
            'COPOD': COPOD(
                contamination=self.contamination
            ),
            'ECOD': ECOD(
                contamination=self.contamination
            ),
            'HBOS': HBOS(
                contamination=self.contamination
            )
        }
        
        # Only use models specified in settings
        for model_name in settings.anomaly_models:
            if model_name in model_configs:
                self.models[model_name] = model_configs[model_name]
                logger.info(f"Initialized {model_name}")
    
    def extract_features(self, logs: List[Dict[str, Any]]) -> Tuple[np.ndarray, List[str]]:
        """
        Extract numerical features from logs for anomaly detection.
        Returns feature matrix and feature names.
        """
        if not logs:
            return np.array([]), []
        
        df = pd.DataFrame(logs)
        features = []
        feature_names = []
        
        # Temporal features
        if 'timestamp' in df.columns:
            df['timestamp'] = pd.to_datetime(df['timestamp'], errors='coerce')
            df['hour'] = df['timestamp'].dt.hour
            df['day_of_week'] = df['timestamp'].dt.dayofweek
            df['is_weekend'] = df['day_of_week'].isin([5, 6]).astype(int)
            df['is_night'] = df['hour'].isin(range(22, 24)) | df['hour'].isin(range(0, 6))
            df['is_night'] = df['is_night'].astype(int)
            
            features.extend(['hour', 'day_of_week', 'is_weekend', 'is_night'])
            feature_names.extend(['hour', 'day_of_week', 'is_weekend', 'is_night'])
        
        # Severity encoding
        severity_map = {'INFO': 0, 'LOW': 1, 'MEDIUM': 2, 'HIGH': 3, 'CRITICAL': 4}
        if 'severity' in df.columns:
            df['severity_numeric'] = df['severity'].map(severity_map).fillna(0)
            features.append('severity_numeric')
            feature_names.append('severity_level')
        
        # User features
        if 'user' in df.columns:
            df['has_admin'] = df['user'].fillna('').str.contains('admin|root|svc', case=False, regex=True).astype(int)
            features.append('has_admin')
            feature_names.append('is_privileged_user')
        
        # IP features
        if 'ip' in df.columns:
            df['has_ip'] = df['ip'].notna().astype(int)
            features.append('has_ip')
            feature_names.append('has_ip_address')
        
        # Message length and entropy (proxy for anomalous content)
        if 'message' in df.columns:
            df['message_length'] = df['message'].fillna('').str.len()
            features.append('message_length')
            feature_names.append('message_length')
        
        # Entity counts
        if 'entities' in df.columns:
            df['ip_count'] = df['entities'].apply(lambda x: len(x.get('ips', [])) if isinstance(x, dict) else 0)
            df['domain_count'] = df['entities'].apply(lambda x: len(x.get('domains', [])) if isinstance(x, dict) else 0)
            df['hash_count'] = df['entities'].apply(lambda x: len(x.get('hashes', [])) if isinstance(x, dict) else 0)
            
            features.extend(['ip_count', 'domain_count', 'hash_count'])
            feature_names.extend(['ip_entity_count', 'domain_entity_count', 'hash_entity_count'])
        
        # Extract feature matrix
        feature_df = df[features].fillna(0)
        
        return feature_df.values, feature_names
    
    def train(self, logs: List[Dict[str, Any]]):
        """
        Train ensemble models on log data.
        Typically trained on baseline/normal logs.
        """
        logger.info(f"Training anomaly models on {len(logs)} logs")
        
        # Extract features
        X, self.feature_names = self.extract_features(logs)
        
        if len(X) < 10:
            logger.warning("Insufficient data for training anomaly models")
            return
        
        # Normalize features
        X_scaled = self.scaler.fit_transform(X)
        
        # Train each model
        for name, model in self.models.items():
            try:
                logger.info(f"Training {name}...")
                model.fit(X_scaled)
                logger.info(f"{name} trained successfully")
            except Exception as e:
                logger.error(f"Failed to train {name}: {e}")
    
    def detect(self, logs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Detect anomalies in logs using ensemble voting.
        Returns logs with anomaly scores and explanations.
        """
        logger.info(f"Detecting anomalies in {len(logs)} logs")
        
        if not self.models:
            logger.warning("No trained models available")
            return logs
        
        # Extract features
        X, feature_names = self.extract_features(logs)
        
        if len(X) == 0:
            logger.warning("No features extracted")
            return logs
        
        # Normalize
        try:
            X_scaled = self.scaler.transform(X)
        except Exception as e:
            logger.warning(f"Scaling failed: {e}, using unscaled features")
            X_scaled = X
        
        # Get predictions from each model
        all_scores = []
        all_labels = []
        
        for name, model in self.models.items():
            try:
                scores = model.decision_function(X_scaled)
                labels = model.predict(X_scaled)
                
                # Normalize scores to 0-1 range
                scores_normalized = (scores - scores.min()) / (scores.max() - scores.min() + 1e-10)
                
                all_scores.append(scores_normalized)
                all_labels.append(labels)
                
                logger.debug(f"{name}: detected {sum(labels)} anomalies")
                
            except Exception as e:
                logger.error(f"{name} prediction failed: {e}")
        
        if not all_scores:
            logger.warning("All models failed to predict")
            return logs
        
        # Ensemble aggregation
        ensemble_scores = np.mean(all_scores, axis=0)
        ensemble_labels = (ensemble_scores > settings.anomaly_threshold).astype(int)
        
        # Attach results to logs
        for i, log in enumerate(logs):
            log['anomaly_detected'] = bool(ensemble_labels[i])
            log['anomaly_score'] = float(ensemble_scores[i])
            log['anomaly_model'] = 'Ensemble'
            
            # Feature contributions (simplified)
            if i < len(X):
                feature_values = X[i]
                contributions = {}
                for j, fname in enumerate(feature_names):
                    if j < len(feature_values):
                        contributions[fname] = float(feature_values[j])
                
                log['anomaly_features'] = contributions
            
            # Audit log anomalies
            if log['anomaly_detected']:
                audit_logger.log_anomaly_detection(
                    event_id=log.get('_id', str(i)),
                    anomaly_score=log['anomaly_score'],
                    model='Ensemble',
                    features=log.get('anomaly_features', {})
                )
        
        anomaly_count = sum(ensemble_labels)
        logger.info(f"Detected {anomaly_count} anomalies ({anomaly_count/len(logs)*100:.1f}%)")
        
        return logs
    
    def detect_single(self, log: Dict[str, Any]) -> Dict[str, Any]:
        """Detect anomaly in single log entry."""
        results = self.detect([log])
        return results[0] if results else log


def get_detector() -> AnomalyDetector:
    """Get anomaly detector instance."""
    return AnomalyDetector()
