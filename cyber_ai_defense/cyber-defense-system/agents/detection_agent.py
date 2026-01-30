"""
Detection Agent - Anomaly and threat pattern detection
"""
import asyncio
from typing import List, Dict, Tuple
from datetime import datetime, timedelta
from collections import defaultdict

# Optional import for loguru
try:
    from loguru import logger
except ImportError:
    import logging
    logger = logging.getLogger(__name__)
    logging.basicConfig(level=logging.INFO)

from utils.scoring import ThreatScorer


class DetectionAgent:
    """
    Detects anomalies and suspicious patterns in security events.
    Uses rule-based detection and statistical analysis.
    """
    
    def __init__(self):
        self.scorer = ThreatScorer()
        self.detection_rules = self._initialize_rules()
        self.baseline_stats = {}
        logger.info("Detection Agent initialized")
    
    def _initialize_rules(self) -> Dict:
        """Initialize detection rules and thresholds"""
        return {
            'brute_force': {
                'failed_login_threshold': 5,
                'time_window_minutes': 10,
                'confidence_threshold': 0.7
            },
            'port_scan': {
                'port_threshold': 5,
                'time_window_minutes': 30,
                'confidence_threshold': 0.6
            },
            'traffic_anomaly': {
                'bytes_threshold': 1000000,  # 1MB
                'requests_per_minute': 100
            },
            'privilege_escalation': {
                'sudo_attempts_threshold': 3,
                'time_window_minutes': 5
            },
            'malware': {
                'signature_confidence': 0.9
            }
        }
    
    async def analyze_events(self, events: List[Dict]) -> Dict:
        """
        Analyze events for suspicious patterns and anomalies
        
        Args:
            events: List of security events from monitoring agent
        
        Returns:
            Detection results with threats and anomalies
        """
        logger.info(f"Analyzing {len(events)} events for threats")
        
        detection_results = {
            'timestamp': datetime.now().isoformat(),
            'events_analyzed': len(events),
            'threats_detected': [],
            'anomalies': [],
            'risk_scores': {},
            'summary': {}
        }
        
        if not events:
            logger.warning("No events to analyze")
            return detection_results
        
        try:
            # Detect brute force attacks
            brute_force_threats = self._detect_brute_force(events)
            detection_results['threats_detected'].extend(brute_force_threats)
            
            # Detect port scanning
            port_scan_threats = self._detect_port_scanning(events)
            detection_results['threats_detected'].extend(port_scan_threats)
            
            # Detect traffic anomalies
            traffic_anomalies = self._detect_traffic_anomalies(events)
            detection_results['anomalies'].extend(traffic_anomalies)
            
            # Detect privilege escalation
            privilege_threats = self._detect_privilege_escalation(events)
            detection_results['threats_detected'].extend(privilege_threats)
            
            # Detect malware signatures
            malware_threats = self._detect_malware_signatures(events)
            detection_results['threats_detected'].extend(malware_threats)
            
            # Calculate IP risk scores
            detection_results['risk_scores'] = self._calculate_ip_risks(events)
            
            # Generate summary
            detection_results['summary'] = self._generate_summary(detection_results)
            
            logger.info(f"Detection complete: {len(detection_results['threats_detected'])} threats, "
                       f"{len(detection_results['anomalies'])} anomalies")
            
            return detection_results
            
        except Exception as e:
            logger.error(f"Error during threat detection: {e}")
            detection_results['error'] = str(e)
            return detection_results
    
    def _detect_brute_force(self, events: List[Dict]) -> List[Dict]:
        """Detect brute force attacks"""
        logger.debug("Detecting brute force attacks")
        
        brute_force_attacks = self.scorer.detect_brute_force(
            events,
            time_window_minutes=self.detection_rules['brute_force']['time_window_minutes'],
            threshold=self.detection_rules['brute_force']['failed_login_threshold']
        )
        
        # Add detection metadata
        for attack in brute_force_attacks:
            attack.update({
                'detected_by': 'detection_agent',
                'detection_timestamp': datetime.now().isoformat(),
                'rule_triggered': 'brute_force_detection'
            })
        
        logger.info(f"Detected {len(brute_force_attacks)} brute force attacks")
        return brute_force_attacks
    
    def _detect_port_scanning(self, events: List[Dict]) -> List[Dict]:
        """Detect port scanning activities"""
        logger.debug("Detecting port scanning")
        
        port_scans = self.scorer.detect_port_scanning(
            events,
            port_threshold=self.detection_rules['port_scan']['port_threshold']
        )
        
        # Add detection metadata
        for scan in port_scans:
            scan.update({
                'detected_by': 'detection_agent',
                'detection_timestamp': datetime.now().isoformat(),
                'rule_triggered': 'port_scan_detection'
            })
        
        logger.info(f"Detected {len(port_scans)} port scanning activities")
        return port_scans
    
    def _detect_traffic_anomalies(self, events: List[Dict]) -> List[Dict]:
        """Detect traffic anomalies and spikes"""
        logger.debug("Detecting traffic anomalies")
        
        anomalies = []
        traffic_events = [e for e in events if e.get('event_type') == 'traffic_spike']
        
        for event in traffic_events:
            bytes_count = event.get('bytes', 0)
            if isinstance(bytes_count, (int, float)) and bytes_count > self.detection_rules['traffic_anomaly']['bytes_threshold']:
                anomaly = {
                    'anomaly_type': 'traffic_spike',
                    'source_ip': event.get('source_ip', 'unknown'),
                    'bytes': bytes_count,
                    'severity': 'high' if bytes_count > 10000000 else 'medium',
                    'confidence': min(1.0, bytes_count / 10000000),
                    'timestamp': event.get('timestamp'),
                    'detected_by': 'detection_agent',
                    'detection_timestamp': datetime.now().isoformat(),
                    'rule_triggered': 'traffic_anomaly_detection'
                }
                anomalies.append(anomaly)
        
        logger.info(f"Detected {len(anomalies)} traffic anomalies")
        return anomalies
    
    def _detect_privilege_escalation(self, events: List[Dict]) -> List[Dict]:
        """Detect privilege escalation attempts"""
        logger.debug("Detecting privilege escalation")
        
        threats = []
        priv_events = [e for e in events if e.get('event_type') == 'privilege_escalation']
        
        # Group by user and time
        user_attempts = defaultdict(list)
        for event in priv_events:
            username = event.get('username', 'unknown')
            user_attempts[username].append(event)
        
        for username, user_events in user_attempts.items():
            if len(user_events) >= self.detection_rules['privilege_escalation']['sudo_attempts_threshold']:
                threat = {
                    'attack_type': 'privilege_escalation',
                    'username': username,
                    'attempt_count': len(user_events),
                    'severity': 'high',
                    'confidence': min(1.0, len(user_events) / 10),
                    'first_attempt': user_events[0].get('timestamp'),
                    'last_attempt': user_events[-1].get('timestamp'),
                    'detected_by': 'detection_agent',
                    'detection_timestamp': datetime.now().isoformat(),
                    'rule_triggered': 'privilege_escalation_detection'
                }
                threats.append(threat)
        
        logger.info(f"Detected {len(threats)} privilege escalation attempts")
        return threats
    
    def _detect_malware_signatures(self, events: List[Dict]) -> List[Dict]:
        """Detect malware signatures"""
        logger.debug("Detecting malware signatures")
        
        threats = []
        malware_events = [e for e in events if e.get('event_type') == 'malware_detected']
        
        for event in malware_events:
            threat = {
                'attack_type': 'malware',
                'signature': event.get('signature', 'unknown'),
                'severity': 'critical',
                'confidence': self.detection_rules['malware']['signature_confidence'],
                'timestamp': event.get('timestamp'),
                'raw_log': event.get('raw_log', ''),
                'detected_by': 'detection_agent',
                'detection_timestamp': datetime.now().isoformat(),
                'rule_triggered': 'malware_signature_detection'
            }
            threats.append(threat)
        
        logger.info(f"Detected {len(threats)} malware signatures")
        return threats
    
    def _calculate_ip_risks(self, events: List[Dict]) -> Dict:
        """Calculate risk scores for all IP addresses"""
        logger.debug("Calculating IP risk scores")
        
        # Get unique IP addresses
        ip_addresses = set()
        for event in events:
            ip = event.get('source_ip')
            if ip and ip != 'unknown':
                ip_addresses.add(ip)
        
        risk_scores = {}
        for ip in ip_addresses:
            risk_data = self.scorer.calculate_ip_risk_score(events, ip)
            if risk_data['score'] > 0:
                risk_scores[ip] = risk_data
        
        logger.info(f"Calculated risk scores for {len(risk_scores)} IP addresses")
        return risk_scores
    
    def _generate_summary(self, detection_results: Dict) -> Dict:
        """Generate detection summary"""
        threats = detection_results['threats_detected']
        anomalies = detection_results['anomalies']
        risk_scores = detection_results['risk_scores']
        
        # Count threat types
        threat_types = defaultdict(int)
        for threat in threats:
            threat_types[threat.get('attack_type', 'unknown')] += 1
        
        # Count severity levels
        severity_counts = defaultdict(int)
        for threat in threats + anomalies:
            severity_counts[threat.get('severity', 'unknown')] += 1
        
        # High-risk IPs
        high_risk_ips = [ip for ip, data in risk_scores.items() 
                        if data.get('risk_level') in ['high', 'critical']]
        
        return {
            'total_threats': len(threats),
            'total_anomalies': len(anomalies),
            'threat_types': dict(threat_types),
            'severity_distribution': dict(severity_counts),
            'high_risk_ips': high_risk_ips,
            'risk_assessment': 'high' if len(high_risk_ips) > 0 or severity_counts.get('critical', 0) > 0 else 'medium' if len(threats) > 0 else 'low'
        }
    
    def update_baseline(self, events: List[Dict]):
        """Update baseline statistics for anomaly detection"""
        logger.info("Updating baseline statistics")
        
        # Calculate baseline metrics
        event_types = defaultdict(int)
        hourly_counts = defaultdict(int)
        
        for event in events:
            event_types[event.get('event_type', 'unknown')] += 1
            
            # Extract hour from timestamp
            try:
                timestamp = datetime.fromisoformat(event.get('timestamp', ''))
                hour = timestamp.hour
                hourly_counts[hour] += 1
            except:
                continue
        
        self.baseline_stats = {
            'event_types': dict(event_types),
            'hourly_distribution': dict(hourly_counts),
            'total_events': len(events),
            'updated_at': datetime.now().isoformat()
        }
        
        logger.info(f"Baseline updated with {len(events)} events")


# Example usage and testing
async def test_detection_agent():
    """Test the detection agent with sample data"""
    from agents.monitoring_agent import test_monitoring_agent
    
    # Get sample events from monitoring agent
    events = await test_monitoring_agent()
    
    agent = DetectionAgent()
    
    print("\nTesting Detection Agent...")
    
    # Analyze events
    results = await agent.analyze_events(events)
    
    print(f"Analysis Results:")
    print(f"- Events analyzed: {results['events_analyzed']}")
    print(f"- Threats detected: {len(results['threats_detected'])}")
    print(f"- Anomalies found: {len(results['anomalies'])}")
    print(f"- IP risk scores: {len(results['risk_scores'])}")
    
    # Print detected threats
    for threat in results['threats_detected']:
        print(f"  Threat: {threat['attack_type']} - Severity: {threat['severity']} - Confidence: {threat['confidence']}")
    
    # Print summary
    print(f"Summary: {results['summary']}")
    
    return results


if __name__ == "__main__":
    asyncio.run(test_detection_agent())