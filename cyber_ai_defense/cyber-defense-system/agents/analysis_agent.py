"""
Analysis Agent - LLM-powered threat classification and reasoning
"""
import asyncio
import json
from typing import List, Dict, Optional
from datetime import datetime

# Optional import for loguru
try:
    from loguru import logger
except ImportError:
    import logging
    logger = logging.getLogger(__name__)
    logging.basicConfig(level=logging.INFO)


class AnalysisAgent:
    """
    Uses LLM reasoning for advanced threat analysis and classification.
    Provides explainable AI decisions with cybersecurity knowledge.
    """
    
    def __init__(self, llm_provider: str = "mock"):
        self.llm_provider = llm_provider
        self.mitre_attack_mapping = self._load_mitre_mappings()
        self.analysis_history = []
        logger.info(f"Analysis Agent initialized with {llm_provider} provider")
    
    def _load_mitre_mappings(self) -> Dict:
        """Load MITRE ATT&CK framework mappings"""
        return {
            'brute_force': {
                'tactic': 'Credential Access',
                'technique': 'T1110 - Brute Force',
                'description': 'Adversaries may use brute force techniques to gain access to accounts'
            },
            'port_scan': {
                'tactic': 'Discovery',
                'technique': 'T1046 - Network Service Scanning',
                'description': 'Adversaries may attempt to get a listing of services running on remote hosts'
            },
            'privilege_escalation': {
                'tactic': 'Privilege Escalation',
                'technique': 'T1548 - Abuse Elevation Control Mechanism',
                'description': 'Adversaries may circumvent mechanisms designed to control elevate privileges'
            },
            'malware': {
                'tactic': 'Execution',
                'technique': 'T1204 - User Execution',
                'description': 'Adversaries may rely upon specific actions by a user in order to gain execution'
            },
            'traffic_spike': {
                'tactic': 'Impact',
                'technique': 'T1499 - Endpoint Denial of Service',
                'description': 'Adversaries may perform Endpoint Denial of Service attacks'
            }
        }
    
    async def analyze_threat(self, threat_data: Dict) -> Dict:
        """
        Perform deep analysis of a detected threat using LLM reasoning
        
        Args:
            threat_data: Threat information from detection agent
        
        Returns:
            Detailed analysis with classification and recommendations
        """
        logger.info(f"Analyzing threat: {threat_data.get('attack_type', 'unknown')}")
        
        try:
            # Prepare analysis context
            analysis_context = self._prepare_analysis_context(threat_data)
            
            # Perform LLM analysis (mock implementation)
            llm_analysis = await self._perform_llm_analysis(analysis_context)
            
            # Enhance with MITRE ATT&CK mapping
            mitre_mapping = self._get_mitre_mapping(threat_data.get('attack_type', ''))
            
            # Calculate confidence and severity
            confidence_score = self._calculate_confidence(threat_data, llm_analysis)
            severity_level = self._determine_severity(threat_data, llm_analysis)
            
            # Generate structured analysis
            analysis_result = {
                'threat_id': f"THR-{datetime.now().strftime('%Y%m%d%H%M%S')}",
                'timestamp': datetime.now().isoformat(),
                'attack_type': threat_data.get('attack_type', 'unknown'),
                'classification': llm_analysis.get('classification', 'unknown'),
                'severity': severity_level,
                'confidence': confidence_score,
                'mitre_attack': mitre_mapping,
                'analysis': {
                    'summary': llm_analysis.get('summary', ''),
                    'indicators': llm_analysis.get('indicators', []),
                    'attack_vector': llm_analysis.get('attack_vector', ''),
                    'potential_impact': llm_analysis.get('potential_impact', ''),
                    'reasoning': llm_analysis.get('reasoning', '')
                },
                'recommendations': llm_analysis.get('recommendations', []),
                'context': analysis_context,
                'analyzed_by': 'analysis_agent',
                'llm_provider': self.llm_provider
            }
            
            # Store in history
            self.analysis_history.append(analysis_result)
            
            logger.info(f"Analysis complete for {analysis_result['threat_id']}")
            return analysis_result
            
        except Exception as e:
            logger.error(f"Error during threat analysis: {e}")
            return self._create_error_analysis(threat_data, str(e))
    
    async def analyze_multiple_threats(self, threats: List[Dict]) -> List[Dict]:
        """Analyze multiple threats in batch"""
        logger.info(f"Analyzing {len(threats)} threats in batch")
        
        analyses = []
        for threat in threats:
            analysis = await self.analyze_threat(threat)
            analyses.append(analysis)
        
        return analyses
    
    def _prepare_analysis_context(self, threat_data: Dict) -> Dict:
        """Prepare context for LLM analysis"""
        return {
            'attack_type': threat_data.get('attack_type', 'unknown'),
            'severity': threat_data.get('severity', 'unknown'),
            'source_ip': threat_data.get('source_ip', 'unknown'),
            'timestamp': threat_data.get('timestamp', ''),
            'event_count': threat_data.get('attempt_count', threat_data.get('scan_count', 1)),
            'additional_data': {
                k: v for k, v in threat_data.items() 
                if k not in ['attack_type', 'severity', 'source_ip', 'timestamp']
            }
        }
    
    async def _perform_llm_analysis(self, context: Dict) -> Dict:
        """
        Perform LLM analysis (mock implementation)
        In production, this would call actual LLM API
        """
        attack_type = context.get('attack_type', 'unknown')
        
        # Mock LLM responses based on attack type
        if attack_type == 'brute_force':
            return {
                'classification': 'Credential Access Attack',
                'summary': 'Multiple failed authentication attempts detected from single source IP, indicating potential brute force attack against user credentials.',
                'indicators': [
                    'High frequency of failed login attempts',
                    'Single source IP targeting multiple usernames',
                    'Short time window between attempts'
                ],
                'attack_vector': 'Network-based credential guessing',
                'potential_impact': 'Unauthorized access to user accounts, potential lateral movement',
                'reasoning': 'The pattern of multiple failed logins from the same IP within a short timeframe is characteristic of automated brute force tools attempting to guess passwords.',
                'recommendations': [
                    'Implement account lockout policies',
                    'Deploy rate limiting on authentication endpoints',
                    'Consider IP-based blocking for repeated failures',
                    'Enable multi-factor authentication',
                    'Monitor for successful logins from the same IP'
                ]
            }
        
        elif attack_type == 'port_scan':
            return {
                'classification': 'Network Reconnaissance',
                'summary': 'Systematic scanning of multiple network ports detected, indicating reconnaissance activity to identify available services.',
                'indicators': [
                    'Multiple port connection attempts',
                    'Sequential or random port targeting',
                    'Short connection durations'
                ],
                'attack_vector': 'Network-based service discovery',
                'potential_impact': 'Information gathering for future attacks, service enumeration',
                'reasoning': 'Port scanning is typically the first phase of a multi-stage attack, used to map network topology and identify potential entry points.',
                'recommendations': [
                    'Implement network segmentation',
                    'Deploy intrusion detection systems',
                    'Configure firewall rules to limit port access',
                    'Monitor for follow-up attacks from the same source',
                    'Consider honeypot deployment'
                ]
            }
        
        elif attack_type == 'privilege_escalation':
            return {
                'classification': 'Privilege Escalation Attempt',
                'summary': 'Multiple privilege escalation attempts detected, indicating potential compromise and lateral movement.',
                'indicators': [
                    'Repeated sudo command usage',
                    'Unusual administrative activity',
                    'Potential credential abuse'
                ],
                'attack_vector': 'Local privilege escalation',
                'potential_impact': 'Administrative access, system compromise, data exfiltration',
                'reasoning': 'Frequent privilege escalation attempts suggest either compromised credentials or insider threat activity.',
                'recommendations': [
                    'Review user privileges and access controls',
                    'Implement privileged access management',
                    'Enable detailed audit logging',
                    'Investigate user account for compromise',
                    'Consider temporary access restriction'
                ]
            }
        
        elif attack_type == 'malware':
            return {
                'classification': 'Malware Detection',
                'summary': 'Malicious software signature detected in system, indicating potential compromise or infection.',
                'indicators': [
                    'Known malware signature match',
                    'Suspicious file behavior',
                    'Potential system compromise'
                ],
                'attack_vector': 'Malware execution',
                'potential_impact': 'System compromise, data theft, lateral movement, persistence',
                'reasoning': 'Detection of malware signatures indicates active threat presence and requires immediate containment.',
                'recommendations': [
                    'Isolate affected system immediately',
                    'Perform full system scan',
                    'Analyze malware sample safely',
                    'Check for lateral movement',
                    'Restore from clean backup if necessary'
                ]
            }
        
        else:
            return {
                'classification': 'Unknown Threat',
                'summary': f'Unclassified security event of type {attack_type} requires further investigation.',
                'indicators': ['Unusual activity pattern'],
                'attack_vector': 'Unknown',
                'potential_impact': 'Potential security risk requiring investigation',
                'reasoning': 'Insufficient data for automated classification, manual analysis recommended.',
                'recommendations': [
                    'Conduct manual investigation',
                    'Gather additional context',
                    'Monitor for related activities',
                    'Update detection rules if necessary'
                ]
            }
    
    def _get_mitre_mapping(self, attack_type: str) -> Dict:
        """Get MITRE ATT&CK mapping for attack type"""
        return self.mitre_attack_mapping.get(attack_type, {
            'tactic': 'Unknown',
            'technique': 'Unknown',
            'description': 'No MITRE ATT&CK mapping available'
        })
    
    def _calculate_confidence(self, threat_data: Dict, llm_analysis: Dict) -> float:
        """Calculate confidence score for the analysis"""
        base_confidence = threat_data.get('confidence', 0.5)
        
        # Adjust based on available indicators
        indicators = llm_analysis.get('indicators', [])
        indicator_boost = min(0.3, len(indicators) * 0.1)
        
        # Adjust based on attack type certainty
        attack_type = threat_data.get('attack_type', 'unknown')
        type_confidence = 0.9 if attack_type != 'unknown' else 0.3
        
        final_confidence = min(1.0, (base_confidence + indicator_boost) * type_confidence)
        return round(final_confidence, 3)
    
    def _determine_severity(self, threat_data: Dict, llm_analysis: Dict) -> str:
        """Determine final severity level"""
        original_severity = threat_data.get('severity', 'low')
        potential_impact = llm_analysis.get('potential_impact', '').lower()
        
        # Escalate severity based on impact analysis
        if any(keyword in potential_impact for keyword in ['compromise', 'exfiltration', 'lateral']):
            if original_severity in ['low', 'medium']:
                return 'high'
            elif original_severity == 'high':
                return 'critical'
        
        return original_severity
    
    def _create_error_analysis(self, threat_data: Dict, error_msg: str) -> Dict:
        """Create error analysis result"""
        return {
            'threat_id': f"ERR-{datetime.now().strftime('%Y%m%d%H%M%S')}",
            'timestamp': datetime.now().isoformat(),
            'attack_type': threat_data.get('attack_type', 'unknown'),
            'classification': 'Analysis Error',
            'severity': 'unknown',
            'confidence': 0.0,
            'error': error_msg,
            'analysis': {
                'summary': f'Analysis failed: {error_msg}',
                'reasoning': 'Automated analysis could not be completed'
            },
            'recommendations': ['Manual investigation required'],
            'analyzed_by': 'analysis_agent'
        }
    
    def get_analysis_history(self, limit: int = 10) -> List[Dict]:
        """Get recent analysis history"""
        return self.analysis_history[-limit:] if self.analysis_history else []
    
    def get_threat_statistics(self) -> Dict:
        """Get statistics about analyzed threats"""
        if not self.analysis_history:
            return {'total_analyses': 0}
        
        attack_types = {}
        severity_counts = {}
        
        for analysis in self.analysis_history:
            attack_type = analysis.get('attack_type', 'unknown')
            severity = analysis.get('severity', 'unknown')
            
            attack_types[attack_type] = attack_types.get(attack_type, 0) + 1
            severity_counts[severity] = severity_counts.get(severity, 0) + 1
        
        return {
            'total_analyses': len(self.analysis_history),
            'attack_types': attack_types,
            'severity_distribution': severity_counts,
            'average_confidence': sum(a.get('confidence', 0) for a in self.analysis_history) / len(self.analysis_history)
        }


# Example usage and testing
async def test_analysis_agent():
    """Test the analysis agent with sample threats"""
    from agents.detection_agent import test_detection_agent
    
    # Get sample detection results
    detection_results = await test_detection_agent()
    threats = detection_results['threats_detected']
    
    agent = AnalysisAgent()
    
    print("\nTesting Analysis Agent...")
    
    if threats:
        # Analyze first threat in detail
        analysis = await agent.analyze_threat(threats[0])
        
        print(f"Analysis Result:")
        print(f"- Threat ID: {analysis['threat_id']}")
        print(f"- Classification: {analysis['classification']}")
        print(f"- Severity: {analysis['severity']}")
        print(f"- Confidence: {analysis['confidence']}")
        print(f"- MITRE ATT&CK: {analysis['mitre_attack']['technique']}")
        print(f"- Summary: {analysis['analysis']['summary']}")
        print(f"- Recommendations: {len(analysis['recommendations'])}")
        
        # Analyze all threats
        all_analyses = await agent.analyze_multiple_threats(threats)
        print(f"\nAnalyzed {len(all_analyses)} threats total")
        
        # Get statistics
        stats = agent.get_threat_statistics()
        print(f"Statistics: {stats}")
        
        return all_analyses
    else:
        print("No threats to analyze")
        return []


if __name__ == "__main__":
    asyncio.run(test_analysis_agent())