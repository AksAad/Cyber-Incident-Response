"""
End-to-end incident processing pipeline.
Orchestrates all components for automated incident response.
"""

from typing import List, Dict, Any
from datetime import datetime, timezone
from config.settings import get_settings
from utils.logger import get_logger
from storage.elastic_client import get_elastic_client
from analytics.anomaly_detection import get_detector
from analytics.behavior_analytics import get_behavior_analytics
from analytics.correlation_engine import get_correlation_engine
from ai.embeddings import get_embedding_model
from ai.agent_graph import get_incident_agent
from ai.playbook_generator import get_playbook_generator
from scoring.fidelity_ranker import get_fidelity_ranker

settings = get_settings()
logger = get_logger()


class IncidentPipeline:
    """
    Orchestrates the complete incident response pipeline:
    1. Fetch recent logs
    2. Run anomaly detection
    3. Perform UEBA analysis
    4. Correlate events into incidents
    5. Rank by fidelity
    6. Generate AI analysis and playbooks
    7. Store incidents
    """
    
    def __init__(self):
        self.storage = get_elastic_client()
        self.detector = get_detector()
        self.ueba = get_behavior_analytics()
        self.embeddings = get_embedding_model()
        self.correlation = get_correlation_engine(self.embeddings)
        self.agent = get_incident_agent()
        self.playbook_gen = get_playbook_generator()
        self.ranker = get_fidelity_ranker()
    
    def run_full_pipeline(self, time_window_hours: int = 24) -> Dict[str, Any]:
        """
        Run complete incident detection and response pipeline.
        Returns pipeline results and statistics.
        """
        logger.info(f"Starting full incident pipeline for last {time_window_hours} hours")
        
        start_time = datetime.now(timezone.utc)
        
        # Step 1: Fetch recent logs
        logger.info("Step 1: Fetching recent logs...")
        logs = self.storage.get_recent_logs(hours=time_window_hours, size=5000)
        logger.info(f"Retrieved {len(logs)} logs")
        
        if not logs:
            logger.warning("No logs found for analysis")
            return {
                'success': True,
                'logs_analyzed': 0,
                'anomalies_detected': 0,
                'incidents_created': 0,
                'duration_seconds': 0
            }
        
        # Step 2: Anomaly detection
        logger.info("Step 2: Running anomaly detection...")
        if len(logs) >= 50:  # Need minimum for training
            # Train on sample
            train_sample = logs[:min(len(logs)//2, 1000)]
            self.detector.train(train_sample)
        
        logs_with_anomalies = self.detector.detect(logs)
        anomalous_logs = [log for log in logs_with_anomalies if log.get('anomaly_detected')]
        logger.info(f"Detected {len(anomalous_logs)} anomalies")
        
        # Step 3: UEBA analysis
        logger.info("Step 3: Performing UEBA analysis...")
        for log in anomalous_logs:
            if log.get('user'):
                ueba_result = self.ueba.calculate_deviation_score('user', log['user'], [log])
                if ueba_result.get('has_baseline'):
                    log['ueba_score'] = ueba_result['deviation_score']
                    log['ueba_deviations'] = ueba_result.get('deviations', [])
        
        # Step 4: Correlation
        logger.info("Step 4: Correlating events into incidents...")
        incidents = self.correlation.correlate_events(anomalous_logs)
        logger.info(f"Created {len(incidents)} initial incidents")
        
        if not incidents:
            logger.info("No incidents to process")
            end_time = datetime.now(timezone.utc)
            duration = (end_time - start_time).total_seconds()
            
            return {
                'success': True,
                'logs_analyzed': len(logs),
                'anomalies_detected': len(anomalous_logs),
                'incidents_created': 0,
                'duration_seconds': duration
            }
        
        # Step 5: Fidelity ranking
        logger.info("Step 5: Calculating fidelity scores...")
        ranked_incidents = self.ranker.rank_incidents(incidents)
        
        # Step 6: AI analysis for high-priority incidents
        logger.info("Step 6: Generating AI analysis and playbooks...")
        processed_incidents = []
        
        for incident in ranked_incidents[:20]:  # Process top 20
            # AI analysis
            analysis = self.agent.analyze_incident(incident)
            incident['analysis'] = analysis
            incident['severity'] = analysis['severity']
            
            # Generate playbook
            playbook = self.playbook_gen.generate_playbook(incident, analysis)
            incident['playbook'] = playbook
            
            processed_incidents.append(incident)
        
        # Step 7: Store incidents
        logger.info("Step 7: Storing incidents...")
        for incident in processed_incidents:
            # Remove full event objects before storage (too large)
            incident_copy = incident.copy()
            if 'events' in incident_copy:
                del incident_copy['events']
            
            self.storage.index_document(
                'incidents',
                incident_copy,
                doc_id=incident['incident_id']
            )
        
        end_time = datetime.now(timezone.utc)
        duration = (end_time - start_time).total_seconds()
        
        logger.info(f"Pipeline complete in {duration:.1f}s")
        
        return {
            'success': True,
            'logs_analyzed': len(logs),
            'anomalies_detected': len(anomalous_logs),
            'incidents_created': len(processed_incidents),
            'high_severity_count': sum(1 for i in processed_incidents if i['severity'] in ['HIGH', 'CRITICAL']),
            'top_incidents': processed_incidents[:5],
            'duration_seconds': duration
        }
    
    def analyze_single_log(self, log: Dict[str, Any]) -> Dict[str, Any]:
        """
        Analyze a single log entry through the pipeline.
        Returns analysis results.
        """
        # Anomaly detection
        analyzed_log = self.detector.detect_single(log)
        
        # UEBA if applicable
        if analyzed_log.get('user'):
            ueba_result = self.ueba.calculate_deviation_score(
                'user',
                analyzed_log['user'],
                [analyzed_log]
            )
            analyzed_log['ueba_result'] = ueba_result
        
        return analyzed_log
    
    def get_incident_by_id(self, incident_id: str) -> Dict[str, Any]:
        """Retrieve incident by ID with full details."""
        incident = self.storage.get_by_id('incidents', incident_id)
        
        if not incident:
            logger.warning(f"Incident not found: {incident_id}")
            return None
        
        return incident
    
    def list_incidents(self, severity: str = None, limit: int = 50) -> List[Dict[str, Any]]:
        """
        List incidents, optionally filtered by severity.
        Returns sorted list by fidelity score.
        """
        if severity:
            incidents = self.storage.get_incidents_by_severity(severity)
        else:
            query = {
                "query": {"match_all": {}},
                "sort": [{"fidelity_score": "desc"}]
            }
            incidents = self.storage.search('incidents', query, size=limit)
        
        return incidents


def get_incident_pipeline() -> IncidentPipeline:
    """Get incident pipeline instance."""
    return IncidentPipeline()
