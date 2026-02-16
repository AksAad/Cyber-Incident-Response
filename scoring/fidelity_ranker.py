"""
Multi-factor fidelity ranking system.
Prioritizes incidents based on risk indicators.
"""

from typing import Dict, Any, List
from config.settings import get_settings
from utils.logger import get_logger
from utils.helpers import get_severity_level

settings = get_settings()
logger = get_logger()


class FidelityRanker:
    """
    Calculates composite fidelity scores for incident prioritization.
    Combines multiple risk factors with configurable weights.
    """
    
    def __init__(self):
        self.weights = {
            'anomaly': settings.fidelity_weight_anomaly,
            'ueba': settings.fidelity_weight_ueba,
            'asset': settings.fidelity_weight_asset,
            'chain': settings.fidelity_weight_chain,
            'rarity': settings.fidelity_weight_rarity
        }
    
    def calculate_fidelity(self, incident: Dict[str, Any]) -> Dict[str, Any]:
        """
        Calculate composite fidelity score for incident.
        Returns score and breakdown of contributing factors.
        """
        scores = {
            'anomaly_score': self._get_anomaly_score(incident),
            'ueba_score': self._get_ueba_score(incident),
            'asset_score': self._get_asset_criticality_score(incident),
            'chain_score': self._get_attack_chain_score(incident),
            'rarity_score': self._get_rarity_score(incident)
        }
        
        # Calculate weighted composite
        composite = (
            scores['anomaly_score'] * self.weights['anomaly'] +
            scores['ueba_score'] * self.weights['ueba'] +
            scores['asset_score'] * self.weights['asset'] +
            scores['chain_score'] * self.weights['chain'] +
            scores['rarity_score'] * self.weights['rarity']
        )
        
        # Normalize to 0-1
        composite = min(max(composite, 0.0), 1.0)
        
        return {
            'fidelity_score': composite,
            'severity': get_severity_level(composite),
            'score_breakdown': scores,
            'weights': self.weights,
            'explanation': self._generate_explanation(scores, composite)
        }
    
    def _get_anomaly_score(self, incident: Dict[str, Any]) -> float:
        """Extract or calculate anomaly score."""
        # Check events for anomaly scores
        events = incident.get('events', [])
        if not events:
            return incident.get('anomaly_score', 0.0)
        
        # Average anomaly scores from events
        anomaly_scores = [e.get('anomaly_score', 0) for e in events if e.get('anomaly_detected')]
        
        if anomaly_scores:
            return sum(anomaly_scores) / len(anomaly_scores)
        
        return incident.get('anomaly_score', 0.0)
    
    def _get_ueba_score(self, incident: Dict[str, Any]) -> float:
        """Extract or calculate UEBA deviation score."""
        return incident.get('ueba_score', 0.0)
    
    def _get_asset_criticality_score(self, incident: Dict[str, Any]) -> float:
        """
        Calculate asset criticality based on involved resources.
        Higher score for critical assets.
        """
        entities = incident.get('entities', {})
        
        # Check for critical assets
        hosts = entities.get('hosts', [])
        users = entities.get('users', [])
        
        criticality = 0.0
        
        # Check hosts against critical asset list
        for host in hosts:
            for critical_asset in settings.critical_assets:
                if critical_asset.lower() in host.lower():
                    criticality = max(criticality, 0.9)
                    break
        
        # Check users against high-value user patterns
        for user in users:
            for high_value_pattern in settings.high_value_users:
                if high_value_pattern.lower() in user.lower():
                    criticality = max(criticality, 0.8)
                    break
        
        # Default criticality for any asset
        if not criticality and (hosts or users):
            criticality = 0.3
        
        return criticality
    
    def _get_attack_chain_score(self, incident: Dict[str, Any]) -> float:
        """
        Calculate attack chain progression score.
        Higher score for incidents showing multi-stage attacks.
        """
        correlation_method = incident.get('correlation_method', '')
        
        # High score for attack chain correlation
        if correlation_method == 'attack_chain':
            return 0.9
        
        # Medium score for multi-event incidents
        event_count = incident.get('event_count', 0)
        if event_count >= 5:
            return 0.7
        elif event_count >= 3:
            return 0.5
        elif event_count >= 2:
            return 0.3
        
        return 0.0
    
    def _get_rarity_score(self, incident: Dict[str, Any]) -> float:
        """
        Calculate event rarity score.
        Rare event types indicate higher risk.
        """
        events = incident.get('events', [])
        if not events:
            return 0.0
        
        # Check for unique event types
        event_types = set([e.get('event_type') for e in events if e.get('event_type')])
        
        # More unique types = potentially more sophisticated attack
        if len(event_types) >= 5:
            return 0.8
        elif len(event_types) >= 3:
            return 0.6
        elif len(event_types) >= 2:
            return 0.4
        
        return 0.2
    
    def _generate_explanation(self, scores: Dict[str, float], composite: float) -> List[str]:
        """Generate human-readable explanation of fidelity score."""
        explanations = []
        
        # Highlight top contributing factors
        sorted_scores = sorted(scores.items(), key=lambda x: x[1], reverse=True)
        
        for score_name, score_value in sorted_scores[:3]:
            if score_value > 0.5:
                factor_name = score_name.replace('_score', '').replace('_', ' ').title()
                weight = self.weights.get(score_name.replace('_score', ''), 0)
                contribution = score_value * weight
                
                explanations.append(
                    f"{factor_name}: {score_value:.2f} (contributes {contribution:.2f} to total)"
                )
        
        # Overall assessment
        severity = get_severity_level(composite)
        explanations.insert(0, f"Overall Severity: {severity} (Score: {composite:.2f})")
        
        return explanations
    
    def rank_incidents(self, incidents: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Rank multiple incidents by fidelity score.
        Returns sorted list of incidents with scores.
        """
        logger.info(f"Ranking {len(incidents)} incidents")
        
        # Calculate fidelity for each
        for incident in incidents:
            fidelity_result = self.calculate_fidelity(incident)
            incident.update(fidelity_result)
        
        # Sort by fidelity score (descending)
        ranked = sorted(incidents, key=lambda x: x.get('fidelity_score', 0), reverse=True)
        
        logger.info(f"Ranking complete. Top score: {ranked[0].get('fidelity_score', 0):.2f}" if ranked else "No incidents ranked")
        
        return ranked


def get_fidelity_ranker() -> FidelityRanker:
    """Get fidelity ranker instance."""
    return FidelityRanker()
