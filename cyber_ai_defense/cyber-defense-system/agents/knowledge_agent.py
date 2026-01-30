"""
Knowledge Agent - Memory, learning, and historical incident storage
"""
import asyncio
import json
import os
from typing import List, Dict, Optional, Tuple
from datetime import datetime, timedelta
from collections import defaultdict

# Optional imports
try:
    import numpy as np
except ImportError:
    np = None

try:
    from loguru import logger
except ImportError:
    import logging
    logger = logging.getLogger(__name__)
    logging.basicConfig(level=logging.INFO)


class KnowledgeAgent:
    """
    Stores and retrieves historical security incidents and analysis results.
    Enables learning from past attacks and provides contextual information.
    """
    
    def __init__(self, storage_path: str = "data/knowledge_base"):
        self.storage_path = storage_path
        self.incidents_db = []
        self.threat_patterns = {}
        self.attack_signatures = {}
        self.response_history = []
        
        # Ensure storage directory exists
        os.makedirs(storage_path, exist_ok=True)
        
        # Load existing knowledge
        self._load_knowledge_base()
        
        logger.info(f"Knowledge Agent initialized with {len(self.incidents_db)} historical incidents")
    
    def _load_knowledge_base(self):
        """Load existing knowledge base from storage"""
        try:
            # Load incidents
            incidents_file = os.path.join(self.storage_path, "incidents.json")
            if os.path.exists(incidents_file):
                with open(incidents_file, 'r') as f:
                    self.incidents_db = json.load(f)
            
            # Load threat patterns
            patterns_file = os.path.join(self.storage_path, "threat_patterns.json")
            if os.path.exists(patterns_file):
                with open(patterns_file, 'r') as f:
                    self.threat_patterns = json.load(f)
            
            # Load attack signatures
            signatures_file = os.path.join(self.storage_path, "attack_signatures.json")
            if os.path.exists(signatures_file):
                with open(signatures_file, 'r') as f:
                    self.attack_signatures = json.load(f)
            
            # Load response history
            responses_file = os.path.join(self.storage_path, "response_history.json")
            if os.path.exists(responses_file):
                with open(responses_file, 'r') as f:
                    self.response_history = json.load(f)
                    
        except Exception as e:
            logger.error(f"Error loading knowledge base: {e}")
    
    def _save_knowledge_base(self):
        """Save knowledge base to storage"""
        try:
            # Save incidents
            with open(os.path.join(self.storage_path, "incidents.json"), 'w') as f:
                json.dump(self.incidents_db, f, indent=2)
            
            # Save threat patterns
            with open(os.path.join(self.storage_path, "threat_patterns.json"), 'w') as f:
                json.dump(self.threat_patterns, f, indent=2)
            
            # Save attack signatures
            with open(os.path.join(self.storage_path, "attack_signatures.json"), 'w') as f:
                json.dump(self.attack_signatures, f, indent=2)
            
            # Save response history
            with open(os.path.join(self.storage_path, "response_history.json"), 'w') as f:
                json.dump(self.response_history, f, indent=2)
                
        except Exception as e:
            logger.error(f"Error saving knowledge base: {e}")
    
    async def store_incident(self, analysis_result: Dict, detection_data: Dict = None) -> str:
        """
        Store a new security incident in the knowledge base
        
        Args:
            analysis_result: Analysis from analysis agent
            detection_data: Original detection data
        
        Returns:
            Incident ID
        """
        incident_id = f"INC-{datetime.now().strftime('%Y%m%d%H%M%S')}"
        
        incident = {
            'incident_id': incident_id,
            'timestamp': datetime.now().isoformat(),
            'threat_id': analysis_result.get('threat_id'),
            'attack_type': analysis_result.get('attack_type'),
            'classification': analysis_result.get('classification'),
            'severity': analysis_result.get('severity'),
            'confidence': analysis_result.get('confidence'),
            'source_ip': analysis_result.get('context', {}).get('source_ip'),
            'mitre_attack': analysis_result.get('mitre_attack', {}),
            'analysis': analysis_result.get('analysis', {}),
            'recommendations': analysis_result.get('recommendations', []),
            'detection_data': detection_data,
            'status': 'new',
            'resolution': None,
            'lessons_learned': [],
            'stored_by': 'knowledge_agent'
        }
        
        self.incidents_db.append(incident)
        
        # Update threat patterns
        await self._update_threat_patterns(incident)
        
        # Update attack signatures
        await self._update_attack_signatures(incident)
        
        # Save to storage
        self._save_knowledge_base()
        
        logger.info(f"Stored incident {incident_id} - {incident['attack_type']}")
        return incident_id
    
    async def find_similar_incidents(self, current_threat: Dict, limit: int = 5) -> List[Dict]:
        """
        Find similar historical incidents using semantic similarity
        
        Args:
            current_threat: Current threat analysis
            limit: Maximum number of similar incidents to return
        
        Returns:
            List of similar incidents with similarity scores
        """
        if not self.incidents_db:
            return []
        
        current_features = self._extract_threat_features(current_threat)
        similarities = []
        
        for incident in self.incidents_db:
            incident_features = self._extract_incident_features(incident)
            similarity = self._calculate_similarity(current_features, incident_features)
            
            if similarity > 0.3:  # Minimum similarity threshold
                similarities.append({
                    'incident': incident,
                    'similarity_score': similarity,
                    'matching_features': self._get_matching_features(current_features, incident_features)
                })
        
        # Sort by similarity and return top results
        similarities.sort(key=lambda x: x['similarity_score'], reverse=True)
        
        logger.info(f"Found {len(similarities)} similar incidents (showing top {limit})")
        return similarities[:limit]
    
    async def get_threat_intelligence(self, attack_type: str) -> Dict:
        """
        Get threat intelligence for specific attack type
        
        Args:
            attack_type: Type of attack to get intelligence for
        
        Returns:
            Threat intelligence summary
        """
        relevant_incidents = [
            inc for inc in self.incidents_db 
            if inc.get('attack_type') == attack_type
        ]
        
        if not relevant_incidents:
            return {
                'attack_type': attack_type,
                'incident_count': 0,
                'intelligence': 'No historical data available'
            }
        
        # Analyze patterns
        source_ips = [inc.get('source_ip') for inc in relevant_incidents if inc.get('source_ip')]
        severity_distribution = defaultdict(int)
        common_indicators = defaultdict(int)
        
        for incident in relevant_incidents:
            severity_distribution[incident.get('severity', 'unknown')] += 1
            
            # Extract indicators from analysis
            indicators = incident.get('analysis', {}).get('indicators', [])
            for indicator in indicators:
                common_indicators[indicator] += 1
        
        # Calculate trends
        recent_incidents = [
            inc for inc in relevant_incidents
            if self._is_recent(inc.get('timestamp'), days=30)
        ]
        
        trend = "increasing" if len(recent_incidents) > len(relevant_incidents) * 0.3 else "stable"
        
        intelligence = {
            'attack_type': attack_type,
            'incident_count': len(relevant_incidents),
            'recent_incidents': len(recent_incidents),
            'trend': trend,
            'common_source_ips': list(set(source_ips))[:10],
            'severity_distribution': dict(severity_distribution),
            'common_indicators': dict(sorted(common_indicators.items(), key=lambda x: x[1], reverse=True)[:5]),
            'mitre_mapping': relevant_incidents[0].get('mitre_attack', {}) if relevant_incidents else {},
            'typical_recommendations': self._get_common_recommendations(relevant_incidents)
        }
        
        logger.info(f"Generated threat intelligence for {attack_type}: {len(relevant_incidents)} incidents")
        return intelligence
    
    async def learn_from_response(self, incident_id: str, response_data: Dict, effectiveness: float):
        """
        Learn from response effectiveness to improve future recommendations
        
        Args:
            incident_id: ID of the incident
            response_data: Response actions taken
            effectiveness: Effectiveness score (0-1)
        """
        # Find the incident
        incident = next((inc for inc in self.incidents_db if inc['incident_id'] == incident_id), None)
        
        if not incident:
            logger.warning(f"Incident {incident_id} not found for learning")
            return
        
        # Store response outcome
        response_record = {
            'incident_id': incident_id,
            'attack_type': incident.get('attack_type'),
            'response_actions': response_data.get('actions', []),
            'effectiveness': effectiveness,
            'timestamp': datetime.now().isoformat(),
            'lessons_learned': response_data.get('lessons_learned', [])
        }
        
        self.response_history.append(response_record)
        
        # Update incident with resolution
        incident['status'] = 'resolved'
        incident['resolution'] = response_record
        incident['lessons_learned'] = response_data.get('lessons_learned', [])
        
        # Update threat patterns with effectiveness data
        attack_type = incident.get('attack_type')
        if attack_type not in self.threat_patterns:
            self.threat_patterns[attack_type] = {'responses': []}
        
        self.threat_patterns[attack_type]['responses'].append({
            'actions': response_data.get('actions', []),
            'effectiveness': effectiveness
        })
        
        self._save_knowledge_base()
        
        logger.info(f"Learned from response to {incident_id} - effectiveness: {effectiveness}")
    
    def _extract_threat_features(self, threat: Dict) -> Dict:
        """Extract features from threat for similarity comparison"""
        return {
            'attack_type': threat.get('attack_type', ''),
            'severity': threat.get('severity', ''),
            'source_ip': threat.get('context', {}).get('source_ip', ''),
            'indicators': threat.get('analysis', {}).get('indicators', []),
            'mitre_tactic': threat.get('mitre_attack', {}).get('tactic', ''),
            'mitre_technique': threat.get('mitre_attack', {}).get('technique', '')
        }
    
    def _extract_incident_features(self, incident: Dict) -> Dict:
        """Extract features from stored incident"""
        return {
            'attack_type': incident.get('attack_type', ''),
            'severity': incident.get('severity', ''),
            'source_ip': incident.get('source_ip', ''),
            'indicators': incident.get('analysis', {}).get('indicators', []),
            'mitre_tactic': incident.get('mitre_attack', {}).get('tactic', ''),
            'mitre_technique': incident.get('mitre_attack', {}).get('technique', '')
        }
    
    def _calculate_similarity(self, features1: Dict, features2: Dict) -> float:
        """Calculate similarity between two feature sets"""
        similarity_score = 0.0
        total_weight = 0.0
        
        # Attack type similarity (high weight)
        if features1['attack_type'] == features2['attack_type']:
            similarity_score += 0.4
        total_weight += 0.4
        
        # Severity similarity (medium weight)
        if features1['severity'] == features2['severity']:
            similarity_score += 0.2
        total_weight += 0.2
        
        # MITRE technique similarity (high weight)
        if features1['mitre_technique'] == features2['mitre_technique']:
            similarity_score += 0.3
        total_weight += 0.3
        
        # Indicators similarity (medium weight)
        indicators1 = set(features1['indicators'])
        indicators2 = set(features2['indicators'])
        if indicators1 and indicators2:
            indicator_similarity = len(indicators1.intersection(indicators2)) / len(indicators1.union(indicators2))
            similarity_score += indicator_similarity * 0.1
        total_weight += 0.1
        
        return similarity_score / total_weight if total_weight > 0 else 0.0
    
    def _get_matching_features(self, features1: Dict, features2: Dict) -> List[str]:
        """Get list of matching features between two feature sets"""
        matches = []
        
        if features1['attack_type'] == features2['attack_type']:
            matches.append('attack_type')
        if features1['severity'] == features2['severity']:
            matches.append('severity')
        if features1['mitre_technique'] == features2['mitre_technique']:
            matches.append('mitre_technique')
        
        # Check indicator overlap
        indicators1 = set(features1['indicators'])
        indicators2 = set(features2['indicators'])
        common_indicators = indicators1.intersection(indicators2)
        if common_indicators:
            matches.append(f"indicators ({len(common_indicators)} common)")
        
        return matches
    
    async def _update_threat_patterns(self, incident: Dict):
        """Update threat patterns based on new incident"""
        attack_type = incident.get('attack_type')
        if not attack_type:
            return
        
        if attack_type not in self.threat_patterns:
            self.threat_patterns[attack_type] = {
                'count': 0,
                'severity_distribution': {},
                'common_sources': {},
                'indicators': {},
                'first_seen': incident['timestamp'],
                'last_seen': incident['timestamp']
            }
        
        pattern = self.threat_patterns[attack_type]
        pattern['count'] += 1
        pattern['last_seen'] = incident['timestamp']
        
        # Update severity distribution
        severity = incident.get('severity', 'unknown')
        pattern['severity_distribution'][severity] = pattern['severity_distribution'].get(severity, 0) + 1
        
        # Update common sources
        source_ip = incident.get('source_ip')
        if source_ip:
            pattern['common_sources'][source_ip] = pattern['common_sources'].get(source_ip, 0) + 1
        
        # Update indicators
        indicators = incident.get('analysis', {}).get('indicators', [])
        for indicator in indicators:
            pattern['indicators'][indicator] = pattern['indicators'].get(indicator, 0) + 1
    
    async def _update_attack_signatures(self, incident: Dict):
        """Update attack signatures for pattern recognition"""
        attack_type = incident.get('attack_type')
        source_ip = incident.get('source_ip')
        
        if not attack_type or not source_ip:
            return
        
        signature_key = f"{attack_type}_{source_ip}"
        
        if signature_key not in self.attack_signatures:
            self.attack_signatures[signature_key] = {
                'attack_type': attack_type,
                'source_ip': source_ip,
                'incidents': [],
                'pattern_strength': 0.0
            }
        
        signature = self.attack_signatures[signature_key]
        signature['incidents'].append(incident['incident_id'])
        signature['pattern_strength'] = min(1.0, len(signature['incidents']) * 0.2)
    
    def _is_recent(self, timestamp_str: str, days: int = 30) -> bool:
        """Check if timestamp is within recent days"""
        try:
            timestamp = datetime.fromisoformat(timestamp_str)
            cutoff = datetime.now() - timedelta(days=days)
            return timestamp > cutoff
        except:
            return False
    
    def _get_common_recommendations(self, incidents: List[Dict]) -> List[str]:
        """Get most common recommendations from similar incidents"""
        recommendation_counts = defaultdict(int)
        
        for incident in incidents:
            recommendations = incident.get('recommendations', [])
            for rec in recommendations:
                recommendation_counts[rec] += 1
        
        # Return top 5 most common recommendations
        sorted_recs = sorted(recommendation_counts.items(), key=lambda x: x[1], reverse=True)
        return [rec for rec, count in sorted_recs[:5]]
    
    def get_knowledge_statistics(self) -> Dict:
        """Get statistics about the knowledge base"""
        if not self.incidents_db:
            return {'total_incidents': 0}
        
        attack_types = defaultdict(int)
        severity_counts = defaultdict(int)
        monthly_counts = defaultdict(int)
        
        for incident in self.incidents_db:
            attack_types[incident.get('attack_type', 'unknown')] += 1
            severity_counts[incident.get('severity', 'unknown')] += 1
            
            # Extract month from timestamp
            try:
                timestamp = datetime.fromisoformat(incident.get('timestamp', ''))
                month_key = timestamp.strftime('%Y-%m')
                monthly_counts[month_key] += 1
            except:
                continue
        
        return {
            'total_incidents': len(self.incidents_db),
            'attack_type_distribution': dict(attack_types),
            'severity_distribution': dict(severity_counts),
            'monthly_incidents': dict(monthly_counts),
            'threat_patterns': len(self.threat_patterns),
            'attack_signatures': len(self.attack_signatures),
            'response_records': len(self.response_history)
        }


# Example usage and testing
async def test_knowledge_agent():
    """Test the knowledge agent with sample data"""
    from agents.analysis_agent import test_analysis_agent
    
    # Get sample analysis results
    analyses = await test_analysis_agent()
    
    agent = KnowledgeAgent()
    
    print("\nTesting Knowledge Agent...")
    
    if analyses:
        # Store first analysis as incident
        incident_id = await agent.store_incident(analyses[0])
        print(f"Stored incident: {incident_id}")
        
        # Find similar incidents
        similar = await agent.find_similar_incidents(analyses[0])
        print(f"Found {len(similar)} similar incidents")
        
        # Get threat intelligence
        attack_type = analyses[0].get('attack_type')
        intelligence = await agent.get_threat_intelligence(attack_type)
        print(f"Threat intelligence for {attack_type}: {intelligence['incident_count']} incidents")
        
        # Simulate learning from response
        await agent.learn_from_response(incident_id, {
            'actions': ['block_ip', 'alert_admin'],
            'lessons_learned': ['Implement rate limiting']
        }, effectiveness=0.8)
        
        # Get statistics
        stats = agent.get_knowledge_statistics()
        print(f"Knowledge base statistics: {stats}")
        
        return agent
    else:
        print("No analyses to store")
        return agent


if __name__ == "__main__":
    asyncio.run(test_knowledge_agent())