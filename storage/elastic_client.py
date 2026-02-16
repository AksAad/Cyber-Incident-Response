"""
Elasticsearch client wrapper with offline fallback.
Provides storage for normalized logs and incident data.
Falls back to in-memory storage if Elasticsearch unavailable.
"""

from typing import List, Dict, Any, Optional
from datetime import datetime
from elasticsearch import Elasticsearch, exceptions as es_exceptions
from config.settings import get_settings
from utils.logger import get_logger

settings = get_settings()
logger = get_logger()


class ElasticsearchClient:    
    def __init__(self):
        self.es: Optional[Elasticsearch] = None
        self.connected = False
        self.fallback_mode = False
        self.in_memory_store: Dict[str, List[Dict]] = {}
        
        if settings.elasticsearch_enabled:
            self._connect()
        else:
            logger.warning("Elasticsearch disabled in config, using in-memory storage")
            self.fallback_mode = True
    
    def _connect(self):
        try:
            self.es = Elasticsearch(
                [settings.get_elasticsearch_url()],
                timeout=settings.elasticsearch_timeout,
                retry_on_timeout=True,
                max_retries=3
            )
            
            if self.es.ping():
                self.connected = True
                logger.info(f"Connected to Elasticsearch at {settings.get_elasticsearch_url()}")
                self._create_indices()
            else:
                raise ConnectionError("Elasticsearch ping failed")
                
        except Exception as e:
            logger.warning(f"Elasticsearch connection failed: {e}")
            logger.warning("Falling back to in-memory storage")
            self.fallback_mode = True
            self.connected = False
    
    def _create_indices(self):
        indices = {
            "logs": {
                "mappings": {
                    "properties": {
                        "timestamp": {"type": "date"},
                        "source": {"type": "keyword"},
                        "event_type": {"type": "keyword"},
                        "severity": {"type": "keyword"},
                        "user": {"type": "keyword"},
                        "host": {"type": "keyword"},
                        "ip": {"type": "ip"},
                        "action": {"type": "keyword"},
                        "message": {"type": "text"},
                        "raw_log": {"type": "text"},
                        "normalized": {"type": "boolean"},
                        "entities": {"type": "object"},
                        "ingestion_time": {"type": "date"}
                    }
                }
            },
            "incidents": {
                "mappings": {
                    "properties": {
                        "incident_id": {"type": "keyword"},
                        "created_at": {"type": "date"},
                        "updated_at": {"type": "date"},
                        "status": {"type": "keyword"},
                        "severity": {"type": "keyword"},
                        "fidelity_score": {"type": "float"},
                        "event_ids": {"type": "keyword"},
                        "event_count": {"type": "integer"},
                        "entities": {"type": "object"},
                        "anomaly_score": {"type": "float"},
                        "ueba_score": {"type": "float"},
                        "correlation_method": {"type": "keyword"},
                        "summary": {"type": "text"},
                        "playbook": {"type": "object"}
                    }
                }
            },
            "behavioral_baselines": {
                "mappings": {
                    "properties": {
                        "entity_type": {"type": "keyword"},
                        "entity_id": {"type": "keyword"},
                        "baseline_start": {"type": "date"},
                        "baseline_end": {"type": "date"},
                        "event_count": {"type": "integer"},
                        "statistics": {"type": "object"},
                        "patterns": {"type": "object"}
                    }
                }
            }
        }
        
        for index_type, config in indices.items():
            index_name = settings.get_index_name(index_type)
            try:
                if not self.es.indices.exists(index=index_name):
                    self.es.indices.create(index=index_name, body=config)
                    logger.info(f"Created index: {index_name}")
            except Exception as e:
                logger.error(f"Failed to create index {index_name}: {e}")
    
    def index_document(self, index_type: str, document: Dict[str, Any], doc_id: Optional[str] = None) -> bool:
        if self.fallback_mode:
            if index_type not in self.in_memory_store:
                self.in_memory_store[index_type] = []
            
            if doc_id:
                document['_id'] = doc_id
            
            self.in_memory_store[index_type].append(document)
            return True
        
        try:
            index_name = settings.get_index_name(index_type)
            self.es.index(index=index_name, id=doc_id, document=document)
            return True
        except Exception as e:
            logger.error(f"Failed to index document: {e}")
            return False
    
    def bulk_index(self, index_type: str, documents: List[Dict[str, Any]]) -> int:
        """
        Bulk index multiple documents.
        Returns number of successful indexes.
        """
        if self.fallback_mode:
            if index_type not in self.in_memory_store:
                self.in_memory_store[index_type] = []
            
            self.in_memory_store[index_type].extend(documents)
            logger.info(f"Bulk indexed {len(documents)} documents to in-memory store")
            return len(documents)
        
        try:
            from elasticsearch.helpers import bulk
            
            index_name = settings.get_index_name(index_type)
            actions = [
                {
                    "_index": index_name,
                    "_source": doc
                }
                for doc in documents
            ]
            
            success, failed = bulk(self.es, actions, raise_on_error=False)
            logger.info(f"Bulk indexed {success} documents, {len(failed)} failed")
            return success
            
        except Exception as e:
            logger.error(f"Bulk indexing failed: {e}")
            return 0
    
    def search(self, index_type: str, query: Dict[str, Any], size: int = 100) -> List[Dict[str, Any]]:
        """
        Search documents with query DSL.
        Falls back to in-memory filtering if ES unavailable.
        """
        if self.fallback_mode:
            # Simple in-memory filtering
            results = self.in_memory_store.get(index_type, [])
            return results[:size]
        
        try:
            index_name = settings.get_index_name(index_type)
            response = self.es.search(index=index_name, body=query, size=size)
            
            hits = response['hits']['hits']
            return [hit['_source'] for hit in hits]
            
        except Exception as e:
            logger.error(f"Search failed: {e}")
            return []
    
    def get_by_id(self, index_type: str, doc_id: str) -> Optional[Dict[str, Any]]:
        """Get document by ID."""
        if self.fallback_mode:
            results = self.in_memory_store.get(index_type, [])
            for doc in results:
                if doc.get('_id') == doc_id or doc.get('incident_id') == doc_id:
                    return doc
            return None
        
        try:
            index_name = settings.get_index_name(index_type)
            response = self.es.get(index=index_name, id=doc_id)
            return response['_source']
        except es_exceptions.NotFoundError:
            return None
        except Exception as e:
            logger.error(f"Get by ID failed: {e}")
            return None
    
    def aggregate(self, index_type: str, aggregations: Dict[str, Any]) -> Dict[str, Any]:
        """
        Perform aggregations for analytics.
        Simplified in fallback mode.
        """
        if self.fallback_mode:
            logger.warning("Aggregations not fully supported in fallback mode")
            return {}
        
        try:
            index_name = settings.get_index_name(index_type)
            response = self.es.search(
                index=index_name,
                body={"aggs": aggregations, "size": 0}
            )
            return response.get('aggregations', {})
            
        except Exception as e:
            logger.error(f"Aggregation failed: {e}")
            return {}
    
    def count(self, index_type: str, query: Optional[Dict[str, Any]] = None) -> int:
        """Count documents matching query."""
        if self.fallback_mode:
            return len(self.in_memory_store.get(index_type, []))
        
        try:
            index_name = settings.get_index_name(index_type)
            response = self.es.count(index=index_name, body=query or {})
            return response['count']
        except Exception as e:
            logger.error(f"Count failed: {e}")
            return 0
    
    def get_recent_logs(self, hours: int = 24, size: int = 1000) -> List[Dict[str, Any]]:
        """Get recent logs for analysis."""
        query = {
            "query": {
                "range": {
                    "timestamp": {
                        "gte": f"now-{hours}h"
                    }
                }
            },
            "sort": [{"timestamp": "desc"}]
        }
        
        return self.search("logs", query, size=size)
    
    def get_incidents_by_severity(self, severity: str) -> List[Dict[str, Any]]:
        """Get incidents filtered by severity."""
        query = {
            "query": {
                "term": {"severity": severity}
            },
            "sort": [{"fidelity_score": "desc"}]
        }
        
        return self.search("incidents", query)
    
    def is_healthy(self) -> bool:
        """Check if storage backend is healthy."""
        if self.fallback_mode:
            return True  # In-memory is always "healthy"
        
        if not self.connected:
            return False
        
        try:
            return self.es.ping()
        except:
            return False


# Global client instance
_es_client: Optional[ElasticsearchClient] = None


def get_elastic_client() -> ElasticsearchClient:
    """Get or create Elasticsearch client singleton."""
    global _es_client
    if _es_client is None:
        _es_client = ElasticsearchClient()
    return _es_client
