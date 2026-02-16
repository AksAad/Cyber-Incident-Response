"""
Log loaders for ingestion pipeline.
Handles file-based and batch ingestion with progress tracking.
"""

from typing import List, Dict, Any
from pathlib import Path
from config.settings import get_settings
from utils.logger import get_logger
from ingestion.parser import get_parser
from ingestion.normalizer import get_normalizer
from storage.elastic_client import get_elastic_client

settings = get_settings()
logger = get_logger()


class LogLoader:
    """
    Manages log ingestion from files into storage.
    Coordinates parsing, normalization, and indexing.
    """
    
    def __init__(self):
        self.parser = get_parser()
        self.normalizer = get_normalizer()
        self.storage = get_elastic_client()
    
    def ingest_file(self, file_path: str) -> Dict[str, Any]:
        """
        Ingest a single file.
        Returns statistics about the ingestion.
        """
        logger.info(f"Starting ingestion of file: {file_path}")
        
        # Validate file exists
        path = Path(file_path)
        if not path.exists():
            logger.error(f"File not found: {file_path}")
            return {
                'success': False,
                'error': 'File not found',
                'file_path': file_path
            }
        
        try:
            # Parse file
            logger.info("Parsing logs...")
            parsed_logs = self.parser.parse_file(file_path)
            
            if not parsed_logs:
                logger.warning("No logs parsed from file")
                return {
                    'success': True,
                    'file_path': file_path,
                    'parsed_count': 0,
                    'normalized_count': 0,
                    'indexed_count': 0
                }
            
            # Normalize logs
            logger.info("Normalizing logs...")
            normalized_logs = self.normalizer.batch_normalize(parsed_logs)
            
            # Index in batches
            logger.info("Indexing logs...")
            indexed_count = 0
            batch_size = settings.max_log_batch_size
            
            for i in range(0, len(normalized_logs), batch_size):
                batch = normalized_logs[i:i + batch_size]
                count = self.storage.bulk_index('logs', batch)
                indexed_count += count
                
                if (i // batch_size + 1) % 10 == 0:
                    logger.info(f"Indexed {indexed_count} logs so far...")
            
            logger.info(f"Ingestion complete: {indexed_count} logs indexed")
            
            return {
                'success': True,
                'file_path': file_path,
                'parsed_count': len(parsed_logs),
                'normalized_count': len(normalized_logs),
                'indexed_count': indexed_count
            }
            
        except Exception as e:
            logger.error(f"Ingestion failed: {e}")
            return {
                'success': False,
                'error': str(e),
                'file_path': file_path
            }
    
    def ingest_directory(self, directory_path: str, pattern: str = "*") -> Dict[str, Any]:
        """
        Ingest all files in directory matching pattern.
        Returns combined statistics.
        """
        logger.info(f"Starting directory ingestion: {directory_path}")
        
        path = Path(directory_path)
        if not path.exists() or not path.is_dir():
            logger.error(f"Invalid directory: {directory_path}")
            return {
                'success': False,
                'error': 'Invalid directory'
            }
        
        # Find matching files
        files = list(path.glob(pattern))
        logger.info(f"Found {len(files)} files matching pattern '{pattern}'")
        
        total_stats = {
            'success': True,
            'files_processed': 0,
            'files_failed': 0,
            'total_parsed': 0,
            'total_normalized': 0,
            'total_indexed': 0,
            'errors': []
        }
        
        for file in files:
            result = self.ingest_file(str(file))
            
            if result['success']:
                total_stats['files_processed'] += 1
                total_stats['total_parsed'] += result.get('parsed_count', 0)
                total_stats['total_normalized'] += result.get('normalized_count', 0)
                total_stats['total_indexed'] += result.get('indexed_count', 0)
            else:
                total_stats['files_failed'] += 1
                total_stats['errors'].append({
                    'file': str(file),
                    'error': result.get('error')
                })
        
        logger.info(f"Directory ingestion complete: {total_stats['files_processed']} files processed")
        
        return total_stats
    
    def ingest_logs_direct(self, logs: List[Dict[str, Any]]) -> int:
        """
        Directly ingest pre-parsed logs (for testing or streaming).
        Returns count of indexed logs.
        """
        logger.info(f"Direct ingestion of {len(logs)} logs")
        
        normalized_logs = self.normalizer.batch_normalize(logs)
        indexed_count = self.storage.bulk_index('logs', normalized_logs)
        
        logger.info(f"Direct ingestion complete: {indexed_count} logs indexed")
        
        return indexed_count


def get_loader() -> LogLoader:
    """Get log loader instance."""
    return LogLoader()
