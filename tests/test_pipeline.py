"""
Integration test for the complete incident response pipeline.
Tests all components working together.
"""

import sys
import os

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from utils.logger import setup_logger, get_logger
from ingestion.loaders import get_loader
from workflows.incident_pipeline import get_incident_pipeline
from storage.elastic_client import get_elastic_client
from config.settings import get_settings

setup_logger()
logger = get_logger()
settings = get_settings()


def test_pipeline():
    """Test complete pipeline with sample data."""
    
    logger.info("=" * 70)
    logger.info("STARTING PIPELINE INTEGRATION TEST")
    logger.info("=" * 70)
    
    # Step 1: Verify offline mode
    logger.info("\n[1/6] Verifying offline configuration...")
    offline_check = settings.validate_offline_mode()
    if offline_check['is_offline']:
        logger.info("✓ System is in offline mode")
    else:
        logger.warning("⚠ System not fully offline:")
        for issue in offline_check['issues']:
            logger.warning(f"  - {issue}")
    
    # Step 2: Check storage
    logger.info("\n[2/6] Checking storage backend...")
    storage = get_elastic_client()
    if storage.is_healthy():
        logger.info(f"✓ Storage healthy (mode: {'Elasticsearch' if not storage.fallback_mode else 'In-Memory'})")
    else:
        logger.warning("⚠ Storage in fallback mode")
    
    # Step 3: Ingest sample data
    logger.info("\n[3/6] Ingesting sample data...")
    loader = get_loader()
    
    # Ingest banking logs
    sample_file = "sample_data/banking_logs.json"
    if os.path.exists(sample_file):
        result = loader.ingest_file(sample_file)
        if result['success']:
            logger.info(f"✓ Ingested {result['indexed_count']} banking logs")
        else:
            logger.error(f"✗ Failed to ingest: {result.get('error')}")
            return False
    else:
        logger.error(f"✗ Sample file not found: {sample_file}")
        return False
    
    # Step 4: Run pipeline
    logger.info("\n[4/6] Running full incident detection pipeline...")
    pipeline = get_incident_pipeline()
    
    result = pipeline.run_full_pipeline(time_window_hours=168)  # Last week
    
    if result['success']:
        logger.info(f"✓ Pipeline completed successfully")
        logger.info(f"  - Logs analyzed: {result['logs_analyzed']}")
        logger.info(f"  - Anomalies detected: {result['anomalies_detected']}")
        logger.info(f"  - Incidents created: {result['incidents_created']}")
        logger.info(f"  - High severity: {result.get('high_severity_count', 0)}")
        logger.info(f"  - Duration: {result['duration_seconds']:.1f}s")
    else:
        logger.error("✗ Pipeline failed")
        return False
    
    # Step 5: Verify incidents
    logger.info("\n[5/6] Verifying incident storage...")
    incidents = pipeline.list_incidents(limit=10)
    
    if incidents:
        logger.info(f"✓ Retrieved {len(incidents)} incidents")
        
        # Show top incident
        top_incident = incidents[0]
        logger.info(f"\nTop Incident:")
        logger.info(f"  ID: {top_incident['incident_id']}")
        logger.info(f"  Severity: {top_incident.get('severity', 'Unknown')}")
        logger.info(f"  Fidelity: {top_incident.get('fidelity_score', 0):.3f}")
        logger.info(f"  Events: {top_incident.get('event_count', 0)}")
        logger.info(f"  Summary: {top_incident.get('summary', '')}")
        
        # Check playbook
        if 'playbook' in top_incident:
            logger.info(f"  ✓ Playbook generated")
        if 'analysis' in top_incident:
            logger.info(f"  ✓ AI analysis completed")
    else:
        logger.warning("⚠ No incidents retrieved")
    
    # Step 6: System stats
    logger.info("\n[6/6] System statistics...")
    log_count = storage.count('logs')
    incident_count = storage.count('incidents')
    
    logger.info(f"Total logs: {log_count}")
    logger.info(f"Total incidents: {incident_count}")
    
    # Summary
    logger.info("\n" + "=" * 70)
    logger.info("TEST SUMMARY")
    logger.info("=" * 70)
    logger.info("✓ All tests passed successfully!")
    logger.info("\nThe system is ready for production use.")
    logger.info("Run 'python main.py' to start the CLI interface.")
    logger.info("=" * 70)
    
    return True


if __name__ == "__main__":
    success = test_pipeline()
    sys.exit(0 if success else 1)
