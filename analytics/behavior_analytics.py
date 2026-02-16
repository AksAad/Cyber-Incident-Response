"""
User and Entity Behavior Analytics (UEBA).
Establishes behavioral baselines and detects deviations.
"""

import pandas as pd
import numpy as np
from typing import Dict, Any, List, Optional
from datetime import datetime, timedelta, timezone
from collections import defaultdict
from config.settings import get_settings
from utils.logger import get_logger
from storage.elastic_client import get_elastic_client

settings = get_settings()
logger = get_logger()


class BehaviorAnalytics:
    """
    UEBA system for detecting behavioral anomalies.
    Tracks user and device behavior patterns over time.
    """
    
    def __init__(self):
        self.storage = get_elastic_client()
        self.baselines = {}
    
    def build_baseline(self, entity_type: str, entity_id: str, logs: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Build behavioral baseline for an entity (user/host/IP).
        Returns baseline statistics and patterns.
        """
        if len(logs) < settings.ueba_min_events_baseline:
            logger.warning(f"Insufficient events ({len(logs)}) to build baseline for {entity_type}:{entity_id}")
            return None
        
        df = pd.DataFrame(logs)
        df['timestamp'] = pd.to_datetime(df['timestamp'], errors='coerce')
        
        baseline = {
            'entity_type': entity_type,
            'entity_id': entity_id,
            'baseline_start': df['timestamp'].min().isoformat() if not df['timestamp'].isna().all() else None,
            'baseline_end': df['timestamp'].max().isoformat() if not df['timestamp'].isna().all() else None,
            'event_count': len(logs),
            'statistics': {},
            'patterns': {}
        }
        
        # Temporal patterns
        if 'timestamp' in df.columns and not df['timestamp'].isna().all():
            df['hour'] = df['timestamp'].dt.hour
            df['day_of_week'] = df['timestamp'].dt.dayofweek
            
            baseline['patterns']['active_hours'] = df['hour'].value_counts().to_dict()
            baseline['patterns']['active_days'] = df['day_of_week'].value_counts().to_dict()
            
            # Login time statistics
            baseline['statistics']['mean_hour'] = float(df['hour'].mean())
            baseline['statistics']['std_hour'] = float(df['hour'].std())
            
            # Weekend vs weekday activity
            df['is_weekend'] = df['day_of_week'].isin([5, 6])
            weekend_ratio = df['is_weekend'].sum() / len(df)
            baseline['statistics']['weekend_activity_ratio'] = float(weekend_ratio)
        
        # Event frequency
        if 'timestamp' in df.columns and not df['timestamp'].isna().all():
            time_diffs = df['timestamp'].diff().dt.total_seconds().dropna()
            if len(time_diffs) > 0:
                baseline['statistics']['mean_event_interval_seconds'] = float(time_diffs.mean())
                baseline['statistics']['std_event_interval_seconds'] = float(time_diffs.std())
        
        # Event type distribution
        if 'event_type' in df.columns:
            event_type_dist = df['event_type'].value_counts(normalize=True).to_dict()
            baseline['patterns']['event_types'] = event_type_dist
        
        # Action distribution
        if 'action' in df.columns:
            action_dist = df['action'].value_counts(normalize=True).to_dict()
            baseline['patterns']['actions'] = action_dist
        
        # Host diversity (for users)
        if 'host' in df.columns:
            unique_hosts = df['host'].nunique()
            baseline['statistics']['unique_hosts'] = int(unique_hosts)
            baseline['statistics']['mean_hosts_per_day'] = unique_hosts / max(1, (df['timestamp'].max() - df['timestamp'].min()).days)
        
        # IP diversity
        if 'ip' in df.columns:
            unique_ips = df['ip'].nunique()
            baseline['statistics']['unique_ips'] = int(unique_ips)
        
        # Severity distribution
        if 'severity' in df.columns:
            severity_dist = df['severity'].value_counts(normalize=True).to_dict()
            baseline['patterns']['severity'] = severity_dist
        
        # Store baseline
        self.baselines[f"{entity_type}:{entity_id}"] = baseline
        
        # Persist to storage
        self.storage.index_document('behavioral_baselines', baseline, doc_id=f"{entity_type}_{entity_id}")
        
        logger.info(f"Built baseline for {entity_type}:{entity_id} with {len(logs)} events")
        
        return baseline
    
    def calculate_deviation_score(self, entity_type: str, entity_id: str, current_logs: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Calculate behavioral deviation score against baseline.
        Returns deviation metrics and explanation.
        """
        baseline_key = f"{entity_type}:{entity_id}"
        
        # Load baseline
        if baseline_key not in self.baselines:
            baseline = self.storage.get_by_id('behavioral_baselines', f"{entity_type}_{entity_id}")
            if baseline:
                self.baselines[baseline_key] = baseline
            else:
                logger.warning(f"No baseline found for {entity_type}:{entity_id}")
                return {
                    'has_baseline': False,
                    'deviation_score': 0.0,
                    'deviations': []
                }
        
        baseline = self.baselines[baseline_key]
        
        if len(current_logs) == 0:
            return {
                'has_baseline': True,
                'deviation_score': 0.0,
                'deviations': []
            }
        
        df = pd.DataFrame(current_logs)
        df['timestamp'] = pd.to_datetime(df['timestamp'], errors='coerce')
        
        deviations = []
        deviation_scores = []
        
        # Temporal deviations
        if 'timestamp' in df.columns and not df['timestamp'].isna().all():
            df['hour'] = df['timestamp'].dt.hour
            current_mean_hour = df['hour'].mean()
            baseline_mean_hour = baseline['statistics'].get('mean_hour', 12)
            baseline_std_hour = baseline['statistics'].get('std_hour', 6)
            
            if baseline_std_hour > 0:
                hour_deviation = abs(current_mean_hour - baseline_mean_hour) / baseline_std_hour
                if hour_deviation > settings.ueba_deviation_threshold:
                    deviations.append({
                        'type': 'temporal_anomaly',
                        'description': f"Unusual activity time: {current_mean_hour:.1f}h vs baseline {baseline_mean_hour:.1f}h",
                        'deviation_magnitude': float(hour_deviation)
                    })
                    deviation_scores.append(min(hour_deviation / 5, 1.0))
        
        # Event volume deviation
        current_event_rate = len(current_logs)
        baseline_event_count = baseline['event_count']
        baseline_days = 30  # Assume 30-day baseline
        baseline_daily_rate = baseline_event_count / baseline_days
        
        if baseline_daily_rate > 0:
            volume_ratio = current_event_rate / baseline_daily_rate
            if volume_ratio > 3.0:  # 3x normal volume
                deviations.append({
                    'type': 'volume_spike',
                    'description': f"Event volume spike: {current_event_rate} events vs baseline {baseline_daily_rate:.1f}/day",
                    'deviation_magnitude': float(volume_ratio)
                })
                deviation_scores.append(min(volume_ratio / 10, 1.0))
            elif volume_ratio < 0.1:  # Very low activity
                deviations.append({
                    'type': 'volume_drop',
                    'description': f"Unusual low activity: {current_event_rate} events",
                    'deviation_magnitude': float(1 / volume_ratio)
                })
                deviation_scores.append(0.3)
        
        # Event type deviation
        if 'event_type' in df.columns and 'event_types' in baseline['patterns']:
            current_types = set(df['event_type'].unique())
            baseline_types = set(baseline['patterns']['event_types'].keys())
            
            new_types = current_types - baseline_types
            if new_types:
                deviations.append({
                    'type': 'new_event_types',
                    'description': f"New event types observed: {', '.join(new_types)}",
                    'deviation_magnitude': len(new_types) / max(len(baseline_types), 1)
                })
                deviation_scores.append(0.5)
        
        # Host diversity deviation (for users)
        if 'host' in df.columns and 'unique_hosts' in baseline['statistics']:
            current_hosts = df['host'].nunique()
            baseline_hosts = baseline['statistics']['unique_hosts']
            
            if current_hosts > baseline_hosts * 2:
                deviations.append({
                    'type': 'host_diversity_spike',
                    'description': f"Accessing unusual number of hosts: {current_hosts} vs baseline {baseline_hosts}",
                    'deviation_magnitude': current_hosts / max(baseline_hosts, 1)
                })
                deviation_scores.append(0.6)
        
        # Privilege escalation indicators
        if 'user' in df.columns:
            privileged_pattern = df['user'].fillna('').str.contains('admin|root|svc', case=False, regex=True)
            if privileged_pattern.any():
                deviations.append({
                    'type': 'privilege_escalation',
                    'description': "Privileged account activity detected",
                    'deviation_magnitude': 0.8
                })
                deviation_scores.append(0.8)
        
        # Calculate composite deviation score
        if deviation_scores:
            composite_score = np.mean(deviation_scores)
        else:
            composite_score = 0.0
        
        return {
            'has_baseline': True,
            'deviation_score': float(composite_score),
            'deviations': deviations,
            'deviation_count': len(deviations)
        }
    
    def analyze_entity(self, entity_type: str, entity_id: str, time_window_hours: int = 24) -> Dict[str, Any]:
        """
        Analyze entity behavior over recent time window.
        Returns UEBA analysis results.
        """
        # Fetch recent logs for entity
        query = {
            "query": {
                "bool": {
                    "must": [
                        {"term": {entity_type: entity_id}},
                        {"range": {"timestamp": {"gte": f"now-{time_window_hours}h"}}}
                    ]
                }
            },
            "sort": [{"timestamp": "desc"}],
            "size": 1000
        }
        
        recent_logs = self.storage.search('logs', query)
        
        # Calculate deviation
        deviation_result = self.calculate_deviation_score(entity_type, entity_id, recent_logs)
        
        return {
            'entity_type': entity_type,
            'entity_id': entity_id,
            'time_window_hours': time_window_hours,
            'event_count': len(recent_logs),
            **deviation_result
        }
    
    def build_all_baselines(self, window_days: int = 30):
        """
        Build baselines for all users and hosts from historical data.
        Should be run during initial setup or periodically.
        """
        logger.info(f"Building baselines from last {window_days} days")
        
        # Fetch historical logs
        query = {
            "query": {
                "range": {
                    "timestamp": {
                        "gte": f"now-{window_days}d"
                    }
                }
            },
            "size": 10000
        }
        
        logs = self.storage.search('logs', query)
        
        if not logs:
            logger.warning("No historical logs found for baseline building")
            return
        
        df = pd.DataFrame(logs)
        
        # Build user baselines
        if 'user' in df.columns:
            users = df['user'].dropna().unique()
            logger.info(f"Building baselines for {len(users)} users")
            
            for user in users:
                user_logs = df[df['user'] == user].to_dict('records')
                if len(user_logs) >= settings.ueba_min_events_baseline:
                    self.build_baseline('user', user, user_logs)
        
        # Build host baselines
        if 'host' in df.columns:
            hosts = df['host'].dropna().unique()
            logger.info(f"Building baselines for {len(hosts)} hosts")
            
            for host in hosts[:100]:  # Limit for performance
                host_logs = df[df['host'] == host].to_dict('records')
                if len(host_logs) >= settings.ueba_min_events_baseline:
                    self.build_baseline('host', host, host_logs)
        
        logger.info("Baseline building complete")


def get_behavior_analytics() -> BehaviorAnalytics:
    """Get behavior analytics instance."""
    return BehaviorAnalytics()
