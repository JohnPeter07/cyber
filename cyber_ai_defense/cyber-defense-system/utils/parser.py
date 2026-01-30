"""
Log parsing utilities for cybersecurity event extraction
"""
import re
from datetime import datetime
from typing import Dict, List, Optional

# Optional import for pandas
try:
    import pandas as pd
except ImportError:
    pd = None

# Optional import for loguru
try:
    from loguru import logger
except ImportError:
    import logging
    logger = logging.getLogger(__name__)
    logging.basicConfig(level=logging.INFO)


class LogParser:
    """Parse various log formats and extract security-relevant events"""
    
    def __init__(self):
        self.patterns = {
            'failed_login': r'Failed password for (\w+) from ([\d.]+)',
            'successful_login': r'Accepted password for (\w+) from ([\d.]+)',
            'suspicious_ip': r'from ((?:\d{1,3}\.){3}\d{1,3})',
            'port_scan': r'port (\d+).*from ([\d.]+)',
            'malware_signature': r'(virus|malware|trojan|backdoor)',
            'traffic_spike': r'bytes=(\d+)',
            'privilege_escalation': r'sudo.*user=(\w+)',
            'file_access': r'(OPEN|READ|WRITE).*file=([^\s]+)'
        }
    
    def parse_auth_logs(self, log_content: str) -> List[Dict]:
        """Parse authentication logs for security events"""
        events = []
        lines = log_content.strip().split('\n')
        
        for line in lines:
            event = self._extract_base_info(line)
            if not event:
                continue
                
            # Check for failed login attempts
            failed_match = re.search(self.patterns['failed_login'], line, re.IGNORECASE)
            if failed_match:
                event.update({
                    'event_type': 'failed_login',
                    'username': failed_match.group(1),
                    'source_ip': failed_match.group(2),
                    'severity': 'medium'
                })
                events.append(event)
                continue
            
            # Check for successful logins
            success_match = re.search(self.patterns['successful_login'], line, re.IGNORECASE)
            if success_match:
                event.update({
                    'event_type': 'successful_login',
                    'username': success_match.group(1),
                    'source_ip': success_match.group(2),
                    'severity': 'low'
                })
                events.append(event)
        
        return events
    
    def parse_network_logs(self, log_content: str) -> List[Dict]:
        """Parse network logs for suspicious activities"""
        events = []
        lines = log_content.strip().split('\n')
        
        for line in lines:
            event = self._extract_base_info(line)
            if not event:
                continue
            
            # Check for port scanning
            port_match = re.search(self.patterns['port_scan'], line, re.IGNORECASE)
            if port_match:
                event.update({
                    'event_type': 'port_scan',
                    'target_port': port_match.group(1),
                    'source_ip': port_match.group(2),
                    'severity': 'high'
                })
                events.append(event)
                continue
            
            # Check for traffic spikes
            traffic_match = re.search(self.patterns['traffic_spike'], line)
            if traffic_match:
                bytes_count = int(traffic_match.group(1))
                if bytes_count > 1000000:  # > 1MB threshold
                    event.update({
                        'event_type': 'traffic_spike',
                        'bytes': bytes_count,
                        'severity': 'medium'
                    })
                    events.append(event)
        
        return events
    
    def parse_system_logs(self, log_content: str) -> List[Dict]:
        """Parse system logs for security events"""
        events = []
        lines = log_content.strip().split('\n')
        
        for line in lines:
            event = self._extract_base_info(line)
            if not event:
                continue
            
            # Check for privilege escalation
            sudo_match = re.search(self.patterns['privilege_escalation'], line)
            if sudo_match:
                event.update({
                    'event_type': 'privilege_escalation',
                    'username': sudo_match.group(1),
                    'severity': 'high'
                })
                events.append(event)
                continue
            
            # Check for malware signatures
            malware_match = re.search(self.patterns['malware_signature'], line, re.IGNORECASE)
            if malware_match:
                event.update({
                    'event_type': 'malware_detected',
                    'signature': malware_match.group(1),
                    'severity': 'critical'
                })
                events.append(event)
        
        return events
    
    def _extract_base_info(self, line: str) -> Optional[Dict]:
        """Extract basic information from log line"""
        if not line.strip():
            return None
        
        # Try to extract timestamp (various formats)
        timestamp_patterns = [
            r'(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})',
            r'(\w{3} \d{1,2} \d{2}:\d{2}:\d{2})',
            r'(\d{2}/\d{2}/\d{4} \d{2}:\d{2}:\d{2})'
        ]
        
        timestamp = None
        for pattern in timestamp_patterns:
            match = re.search(pattern, line)
            if match:
                timestamp = match.group(1)
                break
        
        return {
            'timestamp': timestamp or datetime.now().isoformat(),
            'raw_log': line,
            'parsed_at': datetime.now().isoformat()
        }
    
    def parse_csv_logs(self, file_path: str) -> List[Dict]:
        """Parse CSV formatted logs"""
        try:
            if pd is None:
                logger.error("Pandas not available for CSV parsing")
                return []
                
            df = pd.read_csv(file_path)
            events = []
            
            for _, row in df.iterrows():
                event = {
                    'timestamp': row.get('timestamp', datetime.now().isoformat()),
                    'event_type': row.get('event_type', 'unknown'),
                    'source_ip': row.get('source_ip', ''),
                    'severity': row.get('severity', 'low'),
                    'raw_log': str(row.to_dict()),
                    'parsed_at': datetime.now().isoformat()
                }
                events.append(event)
            
            return events
        except Exception as e:
            logger.error(f"Error parsing CSV logs: {e}")
            return []


def create_sample_logs():
    """Generate sample logs for testing"""
    auth_logs = """
2024-01-30 10:15:23 Failed password for admin from 192.168.1.100
2024-01-30 10:15:25 Failed password for admin from 192.168.1.100
2024-01-30 10:15:27 Failed password for admin from 192.168.1.100
2024-01-30 10:16:01 Accepted password for user1 from 10.0.0.50
2024-01-30 10:20:15 Failed password for root from 203.0.113.45
"""
    
    network_logs = """
2024-01-30 10:25:30 Connection attempt to port 22 from 203.0.113.45
2024-01-30 10:25:31 Connection attempt to port 80 from 203.0.113.45
2024-01-30 10:25:32 Connection attempt to port 443 from 203.0.113.45
2024-01-30 10:30:00 Traffic spike detected: bytes=5000000 from 192.168.1.200
"""
    
    system_logs = """
2024-01-30 11:00:15 sudo command executed by user=hacker
2024-01-30 11:05:22 Virus signature detected in file /tmp/malware.exe
2024-01-30 11:10:30 Trojan activity detected in process explorer.exe
"""
    
    return {
        'auth_logs': auth_logs,
        'network_logs': network_logs,
        'system_logs': system_logs
    }