"""
Monitoring Agent - Log ingestion and preprocessing
"""
import os
import asyncio
from typing import List, Dict, Optional
from datetime import datetime

# Optional import for loguru
try:
    from loguru import logger
except ImportError:
    import logging
    logger = logging.getLogger(__name__)
    logging.basicConfig(level=logging.INFO)

from utils.parser import LogParser


class MonitoringAgent:
    """
    Monitors and preprocesses system/network logs for security events.
    Filters noise and forwards relevant events to detection pipeline.
    """
    
    def __init__(self):
        self.parser = LogParser()
        self.processed_logs = []
        self.noise_filters = [
            'normal user activity',
            'scheduled task',
            'system update',
            'backup process'
        ]
        logger.info("Monitoring Agent initialized")
    
    async def ingest_logs(self, log_source: str, log_type: str = 'auto') -> List[Dict]:
        """
        Ingest logs from various sources (file, string, API)
        
        Args:
            log_source: File path or log content string
            log_type: 'auth', 'network', 'system', 'csv', or 'auto'
        
        Returns:
            List of parsed security events
        """
        logger.info(f"Starting log ingestion from source: {log_source[:50]}...")
        
        try:
            # Determine if source is file path or content
            if os.path.isfile(log_source):
                with open(log_source, 'r', encoding='utf-8') as f:
                    content = f.read()
                logger.info(f"Read {len(content)} characters from file")
            else:
                content = log_source
                logger.info(f"Processing content string of {len(content)} characters")
            
            # Auto-detect log type if not specified
            if log_type == 'auto':
                log_type = self._detect_log_type(content)
                logger.info(f"Auto-detected log type: {log_type}")
            
            # Parse based on log type
            events = await self._parse_by_type(content, log_type)
            
            # Filter noise
            filtered_events = self._filter_noise(events)
            
            # Add metadata
            processed_events = self._add_metadata(filtered_events)
            
            self.processed_logs.extend(processed_events)
            
            logger.info(f"Processed {len(events)} raw events, {len(filtered_events)} after filtering")
            
            return processed_events
            
        except Exception as e:
            logger.error(f"Error during log ingestion: {e}")
            return []
    
    async def _parse_by_type(self, content: str, log_type: str) -> List[Dict]:
        """Parse content based on detected/specified log type"""
        if log_type == 'auth':
            return self.parser.parse_auth_logs(content)
        elif log_type == 'network':
            return self.parser.parse_network_logs(content)
        elif log_type == 'system':
            return self.parser.parse_system_logs(content)
        elif log_type == 'csv':
            # For CSV, we need a file path
            return []
        else:
            # Try all parsers for mixed logs
            events = []
            events.extend(self.parser.parse_auth_logs(content))
            events.extend(self.parser.parse_network_logs(content))
            events.extend(self.parser.parse_system_logs(content))
            return events
    
    def _detect_log_type(self, content: str) -> str:
        """Auto-detect log type based on content patterns"""
        content_lower = content.lower()
        
        # Check for authentication patterns
        auth_keywords = ['failed password', 'accepted password', 'login', 'authentication']
        if any(keyword in content_lower for keyword in auth_keywords):
            return 'auth'
        
        # Check for network patterns
        network_keywords = ['port', 'connection', 'traffic', 'bytes', 'packet']
        if any(keyword in content_lower for keyword in network_keywords):
            return 'network'
        
        # Check for system patterns
        system_keywords = ['sudo', 'virus', 'malware', 'process', 'file']
        if any(keyword in content_lower for keyword in system_keywords):
            return 'system'
        
        return 'mixed'
    
    def _filter_noise(self, events: List[Dict]) -> List[Dict]:
        """Filter out non-security relevant events"""
        filtered = []
        
        for event in events:
            raw_log = event.get('raw_log', '').lower()
            
            # Skip if matches noise patterns
            is_noise = any(noise in raw_log for noise in self.noise_filters)
            
            if not is_noise:
                filtered.append(event)
            else:
                logger.debug(f"Filtered noise event: {raw_log[:100]}")
        
        return filtered
    
    def _add_metadata(self, events: List[Dict]) -> List[Dict]:
        """Add processing metadata to events"""
        for event in events:
            event.update({
                'processed_by': 'monitoring_agent',
                'processing_timestamp': datetime.now().isoformat(),
                'agent_version': '1.0.0'
            })
        
        return events
    
    def get_processing_stats(self) -> Dict:
        """Get statistics about processed logs"""
        if not self.processed_logs:
            return {'total_events': 0, 'event_types': {}}
        
        event_types = {}
        for event in self.processed_logs:
            event_type = event.get('event_type', 'unknown')
            event_types[event_type] = event_types.get(event_type, 0) + 1
        
        return {
            'total_events': len(self.processed_logs),
            'event_types': event_types,
            'last_processed': self.processed_logs[-1].get('processing_timestamp') if self.processed_logs else None
        }
    
    async def monitor_directory(self, directory_path: str, file_pattern: str = "*.log") -> List[Dict]:
        """
        Monitor a directory for new log files
        
        Args:
            directory_path: Directory to monitor
            file_pattern: File pattern to match (e.g., "*.log")
        
        Returns:
            List of events from all matching files
        """
        logger.info(f"Monitoring directory: {directory_path}")
        
        all_events = []
        
        try:
            if not os.path.exists(directory_path):
                logger.warning(f"Directory does not exist: {directory_path}")
                return []
            
            for filename in os.listdir(directory_path):
                if filename.endswith('.log') or filename.endswith('.txt'):
                    file_path = os.path.join(directory_path, filename)
                    logger.info(f"Processing file: {filename}")
                    
                    events = await self.ingest_logs(file_path)
                    all_events.extend(events)
            
            logger.info(f"Processed {len(all_events)} total events from directory")
            return all_events
            
        except Exception as e:
            logger.error(f"Error monitoring directory: {e}")
            return []
    
    def clear_processed_logs(self):
        """Clear processed logs from memory"""
        self.processed_logs.clear()
        logger.info("Cleared processed logs from memory")


# Example usage and testing
async def test_monitoring_agent():
    """Test the monitoring agent with sample data"""
    from utils.parser import create_sample_logs
    
    agent = MonitoringAgent()
    sample_logs = create_sample_logs()
    
    print("Testing Monitoring Agent...")
    
    # Test auth logs
    auth_events = await agent.ingest_logs(sample_logs['auth_logs'], 'auth')
    print(f"Auth events processed: {len(auth_events)}")
    
    # Test network logs
    network_events = await agent.ingest_logs(sample_logs['network_logs'], 'network')
    print(f"Network events processed: {len(network_events)}")
    
    # Test system logs
    system_events = await agent.ingest_logs(sample_logs['system_logs'], 'system')
    print(f"System events processed: {len(system_events)}")
    
    # Get stats
    stats = agent.get_processing_stats()
    print(f"Processing stats: {stats}")
    
    return auth_events + network_events + system_events


if __name__ == "__main__":
    asyncio.run(test_monitoring_agent())