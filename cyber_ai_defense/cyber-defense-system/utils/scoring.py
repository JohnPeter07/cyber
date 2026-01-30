"""
Threat scoring and risk assessment utilities
"""
import math
from typing import Dict, List
from datetime import datetime, timedelta


class ThreatScorer:
    """Calculate threat scores and risk levels"""
    
    def __init__(self):
        self.severity_weights = {
            'critical': 1.0,
            'high': 0.8,
            'medium': 0.6,
            'low': 0.3,
            'info': 0.1
        }
        
        self.event_type_weights = {
            'malware_detected': 1.0,
            'privilege_escalation': 0.9,
            'brute_force': 0.8,
            'port_scan': 0.7,
            'traffic_spike': 0.6,
            'failed_login': 0.4,
            'successful_login': 0.2
        }
    
    def calculate_event_score(self, event: Dict) -> float:
        """Calculate individual event threat score (0-1)"""
        base_score = 0.5
        
        # Apply severity weight
        severity = event.get('severity', 'low').lower()
        severity_multiplier = self.severity_weights.get(severity, 0.3)
        
        # Apply event type weight
        event_type = event.get('event_type', 'unknown').lower()
        type_multiplier = self.event_type_weights.get(event_type, 0.3)
        
        # Calculate final score
        score = base_score * severity_multiplier * type_multiplier
        return min(1.0, max(0.0, score))
    
    def calculate_ip_risk_score(self, events: List[Dict], ip_address: str) -> Dict:
        """Calculate risk score for specific IP address"""
        ip_events = [e for e in events if e.get('source_ip') == ip_address]
        
        if not ip_events:
            return {'score': 0.0, 'risk_level': 'none', 'event_count': 0}
        
        # Base score from individual events
        event_scores = [self.calculate_event_score(event) for event in ip_events]
        base_score = sum(event_scores) / len(event_scores)
        
        # Frequency multiplier (more events = higher risk)
        frequency_multiplier = min(2.0, 1 + (len(ip_events) - 1) * 0.1)
        
        # Time concentration multiplier (events in short time = higher risk)
        time_multiplier = self._calculate_time_concentration(ip_events)
        
        final_score = base_score * frequency_multiplier * time_multiplier
        final_score = min(1.0, final_score)
        
        return {
            'score': round(final_score, 3),
            'risk_level': self._score_to_risk_level(final_score),
            'event_count': len(ip_events),
            'event_types': list(set(e.get('event_type', 'unknown') for e in ip_events))
        }
    
    def detect_brute_force(self, events: List[Dict], time_window_minutes: int = 10, 
                          threshold: int = 5) -> List[Dict]:
        """Detect brute force attacks based on failed login patterns"""
        failed_logins = [e for e in events if e.get('event_type') == 'failed_login']
        
        # Group by IP address
        ip_groups = {}
        for event in failed_logins:
            ip = event.get('source_ip', 'unknown')
            if ip not in ip_groups:
                ip_groups[ip] = []
            ip_groups[ip].append(event)
        
        brute_force_attacks = []
        
        for ip, ip_events in ip_groups.items():
            if len(ip_events) < threshold:
                continue
            
            # Check if events occurred within time window
            timestamps = []
            for event in ip_events:
                try:
                    ts = datetime.fromisoformat(event.get('timestamp', ''))
                    timestamps.append(ts)
                except:
                    continue
            
            if len(timestamps) < threshold:
                continue
            
            timestamps.sort()
            time_diff = (timestamps[-1] - timestamps[0]).total_seconds() / 60
            
            if time_diff <= time_window_minutes:
                attack = {
                    'attack_type': 'brute_force',
                    'source_ip': ip,
                    'attempt_count': len(ip_events),
                    'time_window_minutes': round(time_diff, 2),
                    'severity': 'high' if len(ip_events) > 10 else 'medium',
                    'confidence': min(1.0, len(ip_events) / 20),
                    'first_attempt': timestamps[0].isoformat(),
                    'last_attempt': timestamps[-1].isoformat(),
                    'usernames_targeted': list(set(e.get('username', '') for e in ip_events))
                }
                brute_force_attacks.append(attack)
        
        return brute_force_attacks
    
    def detect_port_scanning(self, events: List[Dict], port_threshold: int = 5) -> List[Dict]:
        """Detect port scanning activities"""
        port_scan_events = [e for e in events if e.get('event_type') == 'port_scan']
        
        # Group by IP address
        ip_groups = {}
        for event in port_scan_events:
            ip = event.get('source_ip', 'unknown')
            if ip not in ip_groups:
                ip_groups[ip] = []
            ip_groups[ip].append(event)
        
        scanning_activities = []
        
        for ip, ip_events in ip_groups.items():
            unique_ports = set(e.get('target_port', '') for e in ip_events)
            
            if len(unique_ports) >= port_threshold:
                activity = {
                    'attack_type': 'port_scan',
                    'source_ip': ip,
                    'ports_scanned': list(unique_ports),
                    'scan_count': len(ip_events),
                    'severity': 'high' if len(unique_ports) > 20 else 'medium',
                    'confidence': min(1.0, len(unique_ports) / 50),
                    'ports_of_interest': self._identify_critical_ports(unique_ports)
                }
                scanning_activities.append(activity)
        
        return scanning_activities
    
    def _calculate_time_concentration(self, events: List[Dict]) -> float:
        """Calculate time concentration multiplier"""
        if len(events) <= 1:
            return 1.0
        
        timestamps = []
        for event in events:
            try:
                ts = datetime.fromisoformat(event.get('timestamp', ''))
                timestamps.append(ts)
            except:
                continue
        
        if len(timestamps) <= 1:
            return 1.0
        
        timestamps.sort()
        time_span = (timestamps[-1] - timestamps[0]).total_seconds() / 3600  # hours
        
        if time_span < 1:  # Events within 1 hour
            return 1.5
        elif time_span < 24:  # Events within 24 hours
            return 1.2
        else:
            return 1.0
    
    def _score_to_risk_level(self, score: float) -> str:
        """Convert numeric score to risk level"""
        if score >= 0.8:
            return 'critical'
        elif score >= 0.6:
            return 'high'
        elif score >= 0.4:
            return 'medium'
        elif score >= 0.2:
            return 'low'
        else:
            return 'minimal'
    
    def _identify_critical_ports(self, ports: set) -> List[str]:
        """Identify critical/sensitive ports in scan"""
        critical_ports = {
            '22': 'SSH',
            '23': 'Telnet',
            '80': 'HTTP',
            '443': 'HTTPS',
            '3389': 'RDP',
            '21': 'FTP',
            '25': 'SMTP',
            '53': 'DNS',
            '135': 'RPC',
            '139': 'NetBIOS',
            '445': 'SMB'
        }
        
        found_critical = []
        for port in ports:
            if str(port) in critical_ports:
                found_critical.append(f"{port} ({critical_ports[str(port)]})")
        
        return found_critical