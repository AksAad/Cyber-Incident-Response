"""
LangGraph agent orchestration for incident response.
Coordinates multi-step reasoning and decision making.
"""

from typing import Dict, Any, List
from langchain.schema import SystemMessage, HumanMessage
from config.settings import get_settings
from utils.logger import get_logger
from ai.llm_interface import get_llm_interface

settings = get_settings()
logger = get_logger()


class IncidentAgent:
    """
    Agent for analyzing and responding to security incidents.
    Uses LLM for intelligent decision making with explainability.
    """
    
    def __init__(self):
        self.llm = get_llm_interface()
    
    def analyze_incident(self, incident: Dict[str, Any]) -> Dict[str, Any]:
        """
        Perform comprehensive incident analysis.
        Returns analysis results with reasoning.
        """
        logger.info(f"Agent analyzing incident: {incident.get('incident_id')}")
        
        # Classification
        classification = self.llm.classify_incident(incident)
        
        # Summary
        summary = self.llm.summarize_incident(incident)
        
        # Reasoning
        reasoning = self.llm.explain_reasoning(incident)
        
        analysis = {
            'classification': classification,
            'summary': summary,
            'reasoning': reasoning,
            'severity': self._determine_severity(incident),
            'recommended_actions': self._recommend_actions(incident, classification)
        }
        
        logger.info(f"Analysis complete: {classification}")
        
        return analysis
    
    def _determine_severity(self, incident: Dict[str, Any]) -> str:
        """Determine incident severity based on scores."""
        fidelity = incident.get('fidelity_score', 0)
        
        if fidelity >= 0.9:
            return 'CRITICAL'
        elif fidelity >= 0.7:
            return 'HIGH'
        elif fidelity >= 0.5:
            return 'MEDIUM'
        elif fidelity >= 0.3:
            return 'LOW'
        else:
            return 'INFO'
    
    def _recommend_actions(self, incident: Dict[str, Any], classification: str) -> List[str]:
        """Recommend initial response actions."""
        actions = []
        
        # General actions
        actions.append("Review incident timeline and events")
        actions.append("Verify affected users and systems")
        
        # Classification-specific actions
        if 'Authentication' in classification:
            actions.extend([
                "Validate user account ownership",
                "Check for password reset attempts",
                "Review MFA status"
            ])
        elif 'Privilege Escalation' in classification:
            actions.extend([
                "Audit privilege changes",
                "Review administrator access logs",
                "Verify authorization workflows"
            ])
        elif 'Lateral Movement' in classification:
            actions.extend([
                "Map network connections",
                "Identify compromised credentials",
                "Isolate affected systems"
            ])
        elif 'Exfiltration' in classification:
            actions.extend([
                "Identify data accessed",
                "Block suspicious connections",
                "Review DLP alerts"
            ])
        else:
            actions.append("Conduct detailed forensic analysis")
        
        return actions


def get_incident_agent() -> IncidentAgent:
    """Get incident agent instance."""
    return IncidentAgent()
