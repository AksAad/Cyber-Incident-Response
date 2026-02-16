"""
Incident correlation engine.
Groups related events into cohesive incidents using multiple strategies.
"""

import numpy as np
from typing import List, Dict, Any, Set
from datetime import datetime, timedelta, timezone
from collections import defaultdict
import hashlib
from config.settings import get_settings
from utils.logger import get_logger, get_audit_logger
from storage.elastic_client import get_elastic_client

settings = get_settings()
logger = get_logger()
audit_logger = get_audit_logger()


class CorrelationEngine:
    """
    Correlates security events into incidents using multiple methods:
    - Temporal correlation (time windows)
    - Entity overlap (shared users/IPs/hosts)
    - Semantic similarity (embeddings)
    - Attack chain patterns
    """
    
    def __init__(self, embeddings_model=None):
        self.storage = get_elastic_client()
        self.embeddings_model = embeddings_model
        self.active_incidents = {}
    
    def _generate_incident_id(self, events: List[Dict[str, Any]]) -> str:
        """Generate unique incident ID based on event content."""
        content = "".join([e.get('message', '') for e in events[:5]])
        hash_obj = hashlib.md5(content.encode())
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
        return f"INC-{timestamp}-{hash_obj.hexdigest()[:8]}"
    
    def temporal_correlation(self, events: List[Dict[str, Any]]) -> List[List[Dict[str, Any]]]:
        """
        Group events within time windows.
        Returns list of event groups.
        """
        if not events:
            return []
        
        # Sort by timestamp
        sorted_events = sorted(
            events,
            key=lambda e: datetime.fromisoformat(e['timestamp']) if e.get('timestamp') else datetime.min
        )
        
        groups = []
        current_group = [sorted_events[0]]
        
        window_delta = timedelta(minutes=settings.correlation_time_window_minutes)
        
        for event in sorted_events[1:]:
            try:
                event_time = datetime.fromisoformat(event['timestamp'])
                last_time = datetime.fromisoformat(current_group[-1]['timestamp'])
                
                if event_time - last_time <= window_delta:
                    current_group.append(event)
                else:
                    if len(current_group) >= settings.correlation_min_events:
                        groups.append(current_group)
                    current_group = [event]
            except (ValueError, KeyError):
                continue
        
        # Add last group
        if len(current_group) >= settings.correlation_min_events:
            groups.append(current_group)
        
        logger.info(f"Temporal correlation: {len(groups)} groups from {len(events)} events")
        return groups
    
    def entity_overlap_correlation(self, events: List[Dict[str, Any]]) -> List[List[Dict[str, Any]]]:
        """
        Group events sharing common entities (users, IPs, hosts).
        Returns list of event groups.
        """
        if not events:
            return []
        
        # Build entity to events mapping
        entity_map = defaultdict(list)
        
        for idx, event in enumerate(events):
            entities = []
            
            if event.get('user'):
                entities.append(('user', event['user']))
            if event.get('ip'):
                entities.append(('ip', event['ip']))
            if event.get('host'):
                entities.append(('host', event['host']))
            
            for entity in entities:
                entity_map[entity].append(idx)
        
        # Find event clusters based on shared entities
        event_groups = defaultdict(set)
        group_id = 0
        event_to_group = {}
        
        for entity, event_indices in entity_map.items():
            if len(event_indices) < 2:
                continue
            
            # Merge events with same entity into group
            existing_groups = set()
            for idx in event_indices:
                if idx in event_to_group:
                    existing_groups.add(event_to_group[idx])
            
            if existing_groups:
                # Merge into first group
                target_group = min(existing_groups)
                for idx in event_indices:
                    event_to_group[idx] = target_group
                    event_groups[target_group].add(idx)
                
                # Merge other groups
                for other_group in existing_groups:
                    if other_group != target_group:
                        event_groups[target_group].update(event_groups[other_group])
                        del event_groups[other_group]
            else:
                # Create new group
                for idx in event_indices:
                    event_to_group[idx] = group_id
                    event_groups[group_id].add(idx)
                group_id += 1
        
        # Convert to event lists
        groups = []
        for event_set in event_groups.values():
            if len(event_set) >= settings.correlation_min_events:
                group_events = [events[idx] for idx in sorted(event_set)]
                groups.append(group_events)
        
        logger.info(f"Entity overlap correlation: {len(groups)} groups from {len(events)} events")
        return groups
    
    def semantic_similarity_correlation(self, events: List[Dict[str, Any]]) -> List[List[Dict[str, Any]]]:
        """
        Group events with similar messages using embeddings.
        Requires embeddings model.
        """
        if not self.embeddings_model or not events:
            logger.debug("Skipping semantic correlation (no embeddings model)")
            return []
        
        try:
            # Extract messages
            messages = [e.get('message', '') for e in events]
            
            # Get embeddings
            embeddings = self.embeddings_model.encode(messages)
            
            # Simple clustering: group events with similarity > threshold
            n = len(embeddings)
            groups = []
            used = set()
            
            for i in range(n):
                if i in used:
                    continue
                
                group = [events[i]]
                used.add(i)
                
                for j in range(i + 1, n):
                    if j in used:
                        continue
                    
                    # Cosine similarity
                    similarity = np.dot(embeddings[i], embeddings[j]) / (
                        np.linalg.norm(embeddings[i]) * np.linalg.norm(embeddings[j]) + 1e-10
                    )
                    
                    if similarity >= settings.correlation_similarity_threshold:
                        group.append(events[j])
                        used.add(j)
                
                if len(group) >= settings.correlation_min_events:
                    groups.append(group)
            
            logger.info(f"Semantic correlation: {len(groups)} groups from {len(events)} events")
            return groups
            
        except Exception as e:
            logger.error(f"Semantic correlation failed: {e}")
            return []
    
    def attack_chain_correlation(self, events: List[Dict[str, Any]]) -> List[List[Dict[str, Any]]]:
        """
        Detect attack chain patterns (e.g., recon -> exploit -> lateral movement).
        Returns list of potential attack chains.
        """
        # Define attack stages
        attack_stages = {
            'reconnaissance': ['scan', 'probe', 'enum', 'discover'],
            'initial_access': ['login', 'auth', 'exploit', 'breach'],
            'execution': ['exec', 'run', 'execute', 'command'],
            'persistence': ['create', 'install', 'schedule', 'registry'],
            'privilege_escalation': ['admin', 'root', 'elevate', 'sudo'],
            'lateral_movement': ['remote', 'rdp', 'ssh', 'psexec'],
            'exfiltration': ['upload', 'transfer', 'copy', 'download']
        }
        
        # Classify events by stage
        event_stages = []
        for event in events:
            message = event.get('message', '').lower()
            action = event.get('action', '').lower()
            
            text = f"{message} {action}"
            
            detected_stage = None
            for stage, keywords in attack_stages.items():
                if any(kw in text for kw in keywords):
                    detected_stage = stage
                    break
            
            event_stages.append({
                'event': event,
                'stage': detected_stage
            })
        
        # Find sequences
        chains = []
        for i, item in enumerate(event_stages):
            if item['stage'] is None:
                continue
            
            chain = [item['event']]
            current_stage_order = list(attack_stages.keys()).index(item['stage'])
            
            # Look for progression
            for j in range(i + 1, min(i + 10, len(event_stages))):
                if event_stages[j]['stage'] is None:
                    continue
                
                next_stage_order = list(attack_stages.keys()).index(event_stages[j]['stage'])
                
                if next_stage_order > current_stage_order:
                    chain.append(event_stages[j]['event'])
                    current_stage_order = next_stage_order
            
            if len(chain) >= 3:  # At least 3 stages
                chains.append(chain)
        
        logger.info(f"Attack chain correlation: {len(chains)} chains detected")
        return chains
    
    def correlate_events(self, events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Correlate events into incidents using all methods.
        Returns list of incident objects.
        """
        logger.info(f"Correlating {len(events)} events into incidents")
        
        if not events:
            return []
        
        # Apply correlation methods
        temporal_groups = self.temporal_correlation(events)
        entity_groups = self.entity_overlap_correlation(events)
        attack_chains = self.attack_chain_correlation(events)
        
        # Combine and deduplicate groups
        all_groups = temporal_groups + entity_groups + attack_chains
        
        # Create incidents
        incidents = []
        
        for group in all_groups:
            incident_id = self._generate_incident_id(group)
            
            # Extract entities
            entities = {
                'users': list(set([e.get('user') for e in group if e.get('user')])),
                'hosts': list(set([e.get('host') for e in group if e.get('host')])),
                'ips': list(set([e.get('ip') for e in group if e.get('ip')]))
            }
            
            # Determine method
            correlation_method = 'multiple'
            if group in temporal_groups:
                correlation_method = 'temporal'
            elif group in entity_groups:
                correlation_method = 'entity_overlap'
            elif group in attack_chains:
                correlation_method = 'attack_chain'
            
            incident = {
                'incident_id': incident_id,
                'created_at': datetime.now(timezone.utc).isoformat(),
                'updated_at': datetime.now(timezone.utc).isoformat(),
                'status': 'new',
                'event_ids': [e.get('_id', str(hash(str(e)))) for e in group],
                'event_count': len(group),
                'entities': entities,
                'correlation_method': correlation_method,
                'summary': self._generate_summary(group),
                'events': group
            }
            
            incidents.append(incident)
            
            # Audit log
            audit_logger.log_incident_correlation(
                incident_id=incident_id,
                event_ids=incident['event_ids'],
                correlation_method=correlation_method,
                confidence=0.8
            )
        
        logger.info(f"Created {len(incidents)} incidents from {len(events)} events")
        
        return incidents
    
    def _generate_summary(self, events: List[Dict[str, Any]]) -> str:
        """Generate human-readable incident summary."""
        if not events:
            return "No events"
        
        event_types = list(set([e.get('event_type', 'unknown') for e in events]))
        users = list(set([e.get('user') for e in events if e.get('user')]))
        hosts = list(set([e.get('host') for e in events if e.get('host')]))
        
        summary_parts = [f"{len(events)} related events"]
        
        if event_types:
            summary_parts.append(f"types: {', '.join(event_types[:3])}")
        if users:
            summary_parts.append(f"users: {', '.join(users[:3])}")
        if hosts:
            summary_parts.append(f"hosts: {', '.join(hosts[:3])}")
        
        return " | ".join(summary_parts)


def get_correlation_engine(embeddings_model=None) -> CorrelationEngine:
    """Get correlation engine instance."""
    return CorrelationEngine(embeddings_model)
