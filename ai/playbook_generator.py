"""
NIST-style incident response playbook generator.
Creates actionable step-by-step response procedures.
"""

from typing import Dict, Any, List
from config.settings import get_settings
from utils.logger import get_logger, get_audit_logger
from ai.llm_interface import get_llm_interface

settings = get_settings()
logger = get_logger()
audit_logger = get_audit_logger()


class PlaybookGenerator:
    """
    Generates incident response playbooks following NIST framework:
    1. Preparation
    2. Detection & Analysis
    3. Containment
    4. Eradication
    5. Recovery
    6. Post-Incident Analysis
    """
    
    def __init__(self):
        self.llm = get_llm_interface()
    
    def generate_playbook(self, incident: Dict[str, Any], analysis: Dict[str, Any]) -> Dict[str, Any]:
        """
        Generate comprehensive incident response playbook.
        Returns structured playbook with actionable steps.
        """
        logger.info(f"Generating playbook for incident: {incident.get('incident_id')}")
        
        classification = analysis.get('classification', 'Unknown')
        severity = analysis.get('severity', 'MEDIUM')
        
        playbook = {
            'incident_id': incident.get('incident_id'),
            'classification': classification,
            'severity': severity,
            'generated_by': 'AI' if self.llm.is_available() else 'Rule-based',
            'phases': {
                'detection': self._generate_detection_steps(incident, analysis),
                'containment': self._generate_containment_steps(incident, analysis),
                'eradication': self._generate_eradication_steps(incident, analysis),
                'recovery': self._generate_recovery_steps(incident, analysis),
                'lessons_learned': self._generate_lessons_steps(incident, analysis)
            }
        }
        
        # Audit log
        audit_logger.log_playbook_generation(
            incident_id=incident.get('incident_id'),
            playbook_type=classification,
            llm_used=self.llm.is_available(),
            step_count=self._count_steps(playbook)
        )
        
        logger.info(f"Playbook generated with {self._count_steps(playbook)} steps")
        
        return playbook
    
    def _count_steps(self, playbook: Dict[str, Any]) -> int:
        """Count total steps in playbook."""
        total = 0
        for phase in playbook.get('phases', {}).values():
            total += len(phase.get('steps', []))
        return total
    
    def _generate_detection_steps(self, incident: Dict[str, Any], analysis: Dict[str, Any]) -> Dict[str, Any]:
        """Generate detection & analysis steps."""
        steps = [
            {
                'step': 1,
                'action': 'Review Incident Timeline',
                'description': f"Examine {incident.get('event_count', 0)} correlated events",
                'details': f"Time range: {self._get_time_range(incident)}"
            },
            {
                'step': 2,
                'action': 'Validate Alert Fidelity',
                'description': f"Confirm fidelity score of {incident.get('fidelity_score', 0):.2f}",
                'details': 'Review anomaly and UEBA scores'
            },
            {
                'step': 3,
                'action': 'Identify Affected Assets',
                'description': 'Catalog all involved users, hosts, and IPs',
                'details': f"Entities: {incident.get('entities', {})}"
            },
            {
                'step': 4,
                'action': 'Gather Evidence',
                'description': 'Collect relevant logs and artifacts',
                'details': 'Preserve forensic evidence for analysis'
            }
        ]
        
        return {
            'phase': 'Detection & Analysis',
            'objective': 'Understand the nature and scope of the incident',
            'steps': steps
        }
    
    def _generate_containment_steps(self, incident: Dict[str, Any], analysis: Dict[str, Any]) -> Dict[str, Any]:
        """Generate containment steps."""
        classification = analysis.get('classification', 'Unknown')
        
        steps = []
        
        # Classification-specific containment
        if 'Authentication' in classification:
            steps = [
                {
                    'step': 1,
                    'action': 'Disable Compromised Accounts',
                    'description': 'Immediately disable affected user accounts',
                    'details': f"Users: {', '.join(incident.get('entities', {}).get('users', []))}"
                },
                {
                    'step': 2,
                    'action': 'Force Password Reset',
                    'description': 'Require password change for affected accounts',
                    'details': 'Ensure strong password policy compliance'
                },
                {
                    'step': 3,
                    'action': 'Enable Enhanced Monitoring',
                    'description': 'Increase logging for affected accounts',
                    'details': 'Monitor for further suspicious activity'
                }
            ]
        elif 'Privilege' in classification:
            steps = [
                {
                    'step': 1,
                    'action': 'Revoke Elevated Privileges',
                    'description': 'Remove unauthorized administrative access',
                    'details': 'Audit all privilege escalations'
                },
                {
                    'step': 2,
                    'action': 'Review Administrative Groups',
                    'description': 'Verify membership in privileged groups',
                    'details': 'Remove unauthorized additions'
                }
            ]
        elif 'Lateral Movement' in classification:
            steps = [
                {
                    'step': 1,
                    'action': 'Isolate Affected Systems',
                    'description': 'Network isolation for compromised hosts',
                    'details': f"Hosts: {', '.join(incident.get('entities', {}).get('hosts', []))}"
                },
                {
                    'step': 2,
                    'action': 'Block Suspicious Connections',
                    'description': 'Firewall rules to prevent spread',
                    'details': 'Monitor for further lateral movement attempts'
                }
            ]
        else:
            # Generic containment
            steps = [
                {
                    'step': 1,
                    'action': 'Isolate Affected Resources',
                    'description': 'Contain the incident to prevent spread',
                    'details': 'Apply necessary network controls'
                },
                {
                    'step': 2,
                    'action': 'Preserve Evidence',
                    'description': 'Create forensic images',
                    'details': 'Maintain chain of custody'
                }
            ]
        
        return {
            'phase': 'Containment',
            'objective': 'Limit damage and prevent incident from spreading',
            'steps': steps
        }
    
    def _generate_eradication_steps(self, incident: Dict[str, Any], analysis: Dict[str, Any]) -> Dict[str, Any]:
        """Generate eradication steps."""
        steps = [
            {
                'step': 1,
                'action': 'Remove Malicious Artifacts',
                'description': 'Delete malware, backdoors, or unauthorized tools',
                'details': 'Verify complete removal with scans'
            },
            {
                'step': 2,
                'action': 'Patch Vulnerabilities',
                'description': 'Apply security updates to exploited systems',
                'details': 'Address root cause of incident'
            },
            {
                'step': 3,
                'action': 'Rebuild Compromised Systems',
                'description': 'Restore from known-good backups if necessary',
                'details': 'Verify integrity before restoration'
            }
        ]
        
        return {
            'phase': 'Eradication',
            'objective': 'Remove threat actor presence and close attack vectors',
            'steps': steps
        }
    
    def _generate_recovery_steps(self, incident: Dict[str, Any], analysis: Dict[str, Any]) -> Dict[str, Any]:
        """Generate recovery steps."""
        steps = [
            {
                'step': 1,
                'action': 'Restore Services',
                'description': 'Bring affected systems back online',
                'details': 'Gradual restoration with monitoring'
            },
            {
                'step': 2,
                'action': 'Verify System Integrity',
                'description': 'Confirm systems are clean and functioning',
                'details': 'Perform security validation checks'
            },
            {
                'step': 3,
                'action': 'Resume Normal Operations',
                'description': 'Return to business-as-usual',
                'details': 'Continue enhanced monitoring'
            },
            {
                'step': 4,
                'action': 'Communicate Status',
                'description': 'Update stakeholders on resolution',
                'details': 'Document incident timeline'
            }
        ]
        
        return {
            'phase': 'Recovery',
            'objective': 'Restore normal operations safely',
            'steps': steps
        }
    
    def _generate_lessons_steps(self, incident: Dict[str, Any], analysis: Dict[str, Any]) -> Dict[str, Any]:
        """Generate post-incident analysis steps."""
        steps = [
            {
                'step': 1,
                'action': 'Document Incident',
                'description': 'Create comprehensive incident report',
                'details': 'Include timeline, impact, and response actions'
            },
            {
                'step': 2,
                'action': 'Identify Improvements',
                'description': 'Analyze response effectiveness',
                'details': 'Document gaps and recommendations'
            },
            {
                'step': 3,
                'action': 'Update Detection Rules',
                'description': 'Enhance monitoring based on lessons learned',
                'details': 'Prevent similar incidents'
            },
            {
                'step': 4,
                'action': 'Conduct Team Review',
                'description': 'Share knowledge with security team',
                'details': 'Update playbooks and procedures'
            }
        ]
        
        return {
            'phase': 'Lessons Learned',
            'objective': 'Improve security posture and response capabilities',
            'steps': steps
        }
    
    def _get_time_range(self, incident: Dict[str, Any]) -> str:
        """Get human-readable time range for incident."""
        events = incident.get('events', [])
        if not events:
            return 'Unknown'
        
        timestamps = [e.get('timestamp') for e in events if e.get('timestamp')]
        if not timestamps:
            return 'Unknown'
        
        earliest = min(timestamps)
        latest = max(timestamps)
        
        return f"{earliest} to {latest}"


def get_playbook_generator() -> PlaybookGenerator:
    """Get playbook generator instance."""
    return PlaybookGenerator()
