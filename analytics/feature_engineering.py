"""
Time-series feature engineering using tsfresh.
Extracts temporal patterns from security events.
"""

import pandas as pd
import numpy as np
from typing import List, Dict, Any
from tsfresh import extract_features
from tsfresh.utilities.dataframe_functions import impute
from tsfresh.feature_extraction import MinimalFCParameters
from config.settings import get_settings
from utils.logger import get_logger

settings = get_settings()
logger = get_logger()


class FeatureEngineer:
    """
    Extract time-series features from security logs.
    Uses tsfresh for automated feature extraction.
    """
    
    def __init__(self):
        # Use minimal feature set for performance
        self.feature_params = MinimalFCParameters()
    
    def prepare_timeseries(self, logs: List[Dict[str, Any]], group_by: str = 'user') -> pd.DataFrame:
        """
        Prepare logs as time-series dataframe for tsfresh.
        Returns dataframe with id, time, and value columns.
        """
        if not logs:
            return pd.DataFrame()
        
        df = pd.DataFrame(logs)
        
        # Ensure timestamp column
        if 'timestamp' not in df.columns:
            logger.warning("No timestamp column found")
            return pd.DataFrame()
        
        df['timestamp'] = pd.to_datetime(df['timestamp'], errors='coerce')
        df = df.dropna(subset=['timestamp'])
        
        if df.empty:
            return pd.DataFrame()
        
        # Sort by time
        df = df.sort_values('timestamp')
        
        # Prepare for tsfresh format
        ts_data = []
        
        for entity_id, group in df.groupby(group_by):
            if len(group) < settings.tsfresh_min_events:
                continue
            
            group = group.sort_values('timestamp')
            
            # Create time index (seconds since first event)
            group['time_index'] = (group['timestamp'] - group['timestamp'].min()).dt.total_seconds()
            
            # Multiple value columns
            for col in ['severity', 'event_type', 'action']:
                if col in group.columns:
                    temp_df = group[['time_index', col]].copy()
                    temp_df['id'] = f"{entity_id}"
                    temp_df['kind'] = col
                    
                    # Encode categorical as numeric
                    if temp_df[col].dtype == 'object':
                        temp_df['value'] = pd.Categorical(temp_df[col]).codes
                    else:
                        temp_df['value'] = temp_df[col]
                    
                    temp_df = temp_df[['id', 'time_index', 'value', 'kind']]
                    ts_data.append(temp_df)
        
        if not ts_data:
            return pd.DataFrame()
        
        ts_df = pd.concat(ts_data, ignore_index=True)
        
        return ts_df
    
    def extract_features(self, logs: List[Dict[str, Any]], group_by: str = 'user') -> Dict[str, Dict[str, float]]:
        """
        Extract time-series features from logs.
        Returns dictionary mapping entity_id to features.
        """
        logger.info(f"Extracting time-series features, grouping by {group_by}")
        
        ts_df = self.prepare_timeseries(logs, group_by)
        
        if ts_df.empty:
            logger.warning("No time-series data prepared")
            return {}
        
        try:
            # Extract features using tsfresh
            logger.info("Running tsfresh feature extraction...")
            
            features_df = extract_features(
                ts_df,
                column_id='id',
                column_sort='time_index',
                column_value='value',
                column_kind='kind',
                default_fc_parameters=self.feature_params,
                impute_function=impute,
                disable_progressbar=True
            )
            
            # Convert to dictionary format
            features_dict = {}
            for idx in features_df.index:
                features_dict[str(idx)] = features_df.loc[idx].to_dict()
            
            logger.info(f"Extracted features for {len(features_dict)} entities")
            
            return features_dict
            
        except Exception as e:
            logger.error(f"Feature extraction failed: {e}")
            return {}
    
    def extract_simple_temporal_features(self, logs: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Extract simple temporal features without tsfresh.
        Fallback for when tsfresh fails or for quick analysis.
        """
        if not logs:
            return {}
        
        df = pd.DataFrame(logs)
        
        if 'timestamp' not in df.columns:
            return {}
        
        df['timestamp'] = pd.to_datetime(df['timestamp'], errors='coerce')
        df = df.dropna(subset=['timestamp'])
        
        if df.empty:
            return {}
        
        features = {}
        
        # Time-based features
        df['hour'] = df['timestamp'].dt.hour
        df['day_of_week'] = df['timestamp'].dt.dayofweek
        
        features['event_count'] = len(df)
        features['unique_hours'] = int(df['hour'].nunique())
        features['unique_days'] = int(df['day_of_week'].nunique())
        
        # Event frequency
        time_span = (df['timestamp'].max() - df['timestamp'].min()).total_seconds()
        if time_span > 0:
            features['events_per_hour'] = len(df) / (time_span / 3600)
        else:
            features['events_per_hour'] = 0
        
        # Distribution statistics
        features['mean_hour'] = float(df['hour'].mean())
        features['std_hour'] = float(df['hour'].std())
        
        # Weekend activity
        weekend_events = df['day_of_week'].isin([5, 6]).sum()
        features['weekend_ratio'] = weekend_events / len(df)
        
        # Night activity (10 PM - 6 AM)
        night_hours = [22, 23, 0, 1, 2, 3, 4, 5]
        night_events = df['hour'].isin(night_hours).sum()
        features['night_activity_ratio'] = night_events / len(df)
        
        # Event bursts (events within 1 minute)
        df = df.sort_values('timestamp')
        time_diffs = df['timestamp'].diff().dt.total_seconds()
        burst_events = (time_diffs < 60).sum()
        features['burst_event_ratio'] = burst_events / max(len(df) - 1, 1)
        
        return features


def get_feature_engineer() -> FeatureEngineer:
    """Get feature engineer instance."""
    return FeatureEngineer()
