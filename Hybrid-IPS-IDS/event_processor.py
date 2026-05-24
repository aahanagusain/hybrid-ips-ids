"""
Unified Event Processor for IDS/IPS System
Handles the complete flow from detection to logging to IPS blocking to dashboard alerts
"""

import logging
from datetime import datetime
from typing import Dict, List, Any, Optional
from dataclasses import dataclass
import json

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

@dataclass
class SecurityEvent:
    """Security event data structure"""
    timestamp: datetime
    source_ip: str
    event_type: str
    severity: str
    description: str
    source_module: str
    raw_data: Dict[str, Any]
    blocked: bool = False
    ips_action: str = None

class EventProcessor:
    """Central event processor for IDS/IPS system"""
    
    def __init__(self, intrusion_detector, anomaly_detector, ips_system, logging_system):
        """
        Initialize the event processor with all system components
        
        Args:
            intrusion_detector: IntrusionDetector instance
            anomaly_detector: AnomalyDetector instance
            ips_system: IPSSystem instance
            logging_system: IDSSLoggingSystem instance
        """
        self.intrusion_detector = intrusion_detector
        self.anomaly_detector = anomaly_detector
        self.ips_system = ips_system
        self.logging_system = logging_system
        
        # Event queue for real-time processing
        self.event_queue = []
        self.max_queue_size = 1000
        
        # Statistics
        self.stats = {
            'total_events_processed': 0,
            'threats_detected': 0,
            'ips_blocks_triggered': 0,
            'errors': 0
        }
        
        logger.info("Event Processor initialized")
    
    def process_packet_event(self, source_ip: str, destination_port: int, 
                           timestamp: str = None, request_data: str = None) -> Dict[str, Any]:
        """
        Process a packet event through the complete detection pipeline
        
        Args:
            source_ip: Source IP address
            destination_port: Destination port
            timestamp: Event timestamp (optional)
            request_data: Request data (optional)
            
        Returns:
            Processing results with threats detected and actions taken
        """
        try:
            # Step 1: Intrusion Detection
            threats = self.intrusion_detector.process_packet(
                source_ip, destination_port, timestamp, request_data
            )
            
            # Step 2: Process detected threats
            results = []
            for threat in threats:
                result = self._process_security_event(
                    source_ip=threat['source_ip'],
                    event_type=threat['attack_type'],
                    severity=threat['severity'],
                    description=threat['description'],
                    source_module='intrusion_detector',
                    raw_data=threat
                )
                results.append(result)
            
            return {
                'success': True,
                'threats_detected': len(threats),
                'threats': threats,
                'processing_results': results,
                'timestamp': datetime.now().isoformat()
            }
            
        except Exception as e:
            logger.error(f"Error processing packet event: {e}")
            self.stats['errors'] += 1
            return {
                'success': False,
                'error': str(e),
                'timestamp': datetime.now().isoformat()
            }
    
    def process_request_event(self, source_ip: str, endpoint: str, 
                             timestamp: str = None, user_id: str = None, 
                             user_agent: str = None) -> Dict[str, Any]:
        """
        Process a request event through the anomaly detection pipeline
        
        Args:
            source_ip: Source IP address
            endpoint: Request endpoint
            timestamp: Event timestamp (optional)
            user_id: User ID (optional)
            user_agent: User agent (optional)
            
        Returns:
            Processing results with anomalies detected and actions taken
        """
        try:
            # Step 1: Anomaly Detection
            anomalies = self.anomaly_detector.process_request(
                source_ip, endpoint, timestamp, user_id, user_agent
            )
            
            # Step 2: Process detected anomalies
            results = []
            for anomaly in anomalies:
                result = self._process_security_event(
                    source_ip=anomaly['source_ip'],
                    event_type=anomaly['anomaly_type'],
                    severity=anomaly['severity'],
                    description=anomaly['description'],
                    source_module='anomaly_detector',
                    raw_data=anomaly
                )
                results.append(result)
            
            return {
                'success': True,
                'anomalies_detected': len(anomalies),
                'anomalies': anomalies,
                'processing_results': results,
                'timestamp': datetime.now().isoformat()
            }
            
        except Exception as e:
            logger.error(f"Error processing request event: {e}")
            self.stats['errors'] += 1
            return {
                'success': False,
                'error': str(e),
                'timestamp': datetime.now().isoformat()
            }
    
    def _process_security_event(self, source_ip: str, event_type: str, severity: str,
                               description: str, source_module: str, 
                               raw_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Process a single security event through the complete pipeline
        
        Args:
            source_ip: Source IP address
            event_type: Type of security event
            severity: Event severity
            description: Event description
            source_module: Module that detected the event
            raw_data: Raw event data
            
        Returns:
            Processing result with actions taken
        """
        try:
            # Initialize result
            result = {
                'source_ip': source_ip,
                'event_type': event_type,
                'severity': severity,
                'description': description,
                'source_module': source_module,
                'timestamp': datetime.now().isoformat(),
                'logged': False,
                'ips_blocked': False,
                'ips_action': None,
                'dashboard_alert': False
            }
            
            # Step 1: Log the event
            logged = self.logging_system.add_log(
                ip_address=source_ip,
                attack_type=event_type,
                severity=severity,
                description=description,
                source_module=source_module,
                blocked=False,  # Will be updated after IPS processing
                raw_data=raw_data
            )
            result['logged'] = logged
            
            # Step 2: IPS Processing
            blocked = False
            ips_action = None
            
            if severity in ['high', 'medium']:
                # Process through IPS system
                blocked = self.ips_system.process_alert(
                    source_ip, event_type, severity, description
                )
                
                if blocked:
                    ips_action = "BLOCKED"
                    self.stats['ips_blocks_triggered'] += 1
                else:
                    ips_action = "MONITORED"
            
            result['ips_blocked'] = blocked
            result['ips_action'] = ips_action
            
            # Step 3: Update log with IPS result
            if logged and blocked is not None:
                # Update the log entry with IPS action
                self._update_log_with_ips_result(source_ip, event_type, blocked)
            
            # Step 4: Add to dashboard alert queue
            self._add_to_dashboard_queue(result)
            result['dashboard_alert'] = True
            
            # Step 5: Update statistics
            self.stats['total_events_processed'] += 1
            self.stats['threats_detected'] += 1
            
            logger.info(f"Processed security event: {event_type} from {source_ip} - {ips_action}")
            
            return result
            
        except Exception as e:
            logger.error(f"Error processing security event: {e}")
            self.stats['errors'] += 1
            return {
                'source_ip': source_ip,
                'event_type': event_type,
                'severity': severity,
                'error': str(e),
                'timestamp': datetime.now().isoformat()
            }
    
    def _update_log_with_ips_result(self, source_ip: str, event_type: str, blocked: bool):
        """Update log entry with IPS blocking result"""
        try:
            # This would typically update the most recent log entry
            # For now, we'll add a new entry with IPS result
            self.logging_system.add_log(
                ip_address=source_ip,
                attack_type=f"{event_type} - IPS Action",
                severity="info",
                description=f"IPS action: {'BLOCKED' if blocked else 'MONITORED'}",
                source_module="ips_system",
                blocked=blocked,
                raw_data={"ips_action": "blocked" if blocked else "monitored"}
            )
        except Exception as e:
            logger.error(f"Error updating log with IPS result: {e}")
    
    def _add_to_dashboard_queue(self, event_result: Dict[str, Any]):
        """Add event to dashboard alert queue"""
        try:
            # Add to internal queue
            self.event_queue.append(event_result)
            
            # Maintain queue size
            if len(self.event_queue) > self.max_queue_size:
                self.event_queue.pop(0)
            
        except Exception as e:
            logger.error(f"Error adding to dashboard queue: {e}")
    
    def get_dashboard_alerts(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Get recent alerts for dashboard display"""
        try:
            # Return most recent alerts from queue
            return self.event_queue[-limit:] if self.event_queue else []
        except Exception as e:
            logger.error(f"Error getting dashboard alerts: {e}")
            return []
    
    def get_processing_statistics(self) -> Dict[str, Any]:
        """Get comprehensive processing statistics"""
        try:
            # Get statistics from all components
            detector_stats = self.intrusion_detector.get_all_statistics()
            anomaly_stats = self.anomaly_detector.get_statistics()
            ips_stats = self.ips_system.get_ips_statistics()
            log_stats = self.logging_system.get_log_statistics()
            
            return {
                'event_processor': self.stats,
                'intrusion_detector': detector_stats,
                'anomaly_detector': anomaly_stats,
                'ips_system': ips_stats,
                'logging_system': log_stats,
                'dashboard_queue_size': len(self.event_queue),
                'timestamp': datetime.now().isoformat()
            }
        except Exception as e:
            logger.error(f"Error getting processing statistics: {e}")
            return {'error': str(e)}
    
    def process_custom_event(self, event_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Process a custom security event
        
        Args:
            event_data: Dictionary containing event data
            
        Returns:
            Processing result
        """
        try:
            required_fields = ['source_ip', 'event_type', 'severity', 'description']
            if not all(field in event_data for field in required_fields):
                return {
                    'success': False,
                    'error': 'Missing required fields',
                    'required_fields': required_fields
                }
            
            result = self._process_security_event(
                source_ip=event_data['source_ip'],
                event_type=event_data['event_type'],
                severity=event_data['severity'],
                description=event_data['description'],
                source_module=event_data.get('source_module', 'custom'),
                raw_data=event_data.get('raw_data', {})
            )
            
            return {
                'success': True,
                'result': result,
                'timestamp': datetime.now().isoformat()
            }
            
        except Exception as e:
            logger.error(f"Error processing custom event: {e}")
            self.stats['errors'] += 1
            return {
                'success': False,
                'error': str(e),
                'timestamp': datetime.now().isoformat()
            }
    
    def clear_dashboard_queue(self):
        """Clear the dashboard alert queue"""
        try:
            self.event_queue.clear()
            logger.info("Dashboard alert queue cleared")
        except Exception as e:
            logger.error(f"Error clearing dashboard queue: {e}")
    
    def get_recent_events_by_ip(self, ip_address: str, limit: int = 20) -> List[Dict[str, Any]]:
        """Get recent events for a specific IP"""
        try:
            # Get from logging system
            logs = self.logging_system.get_logs_by_ip(ip_address, limit)
            
            # Get from dashboard queue
            queue_events = [
                event for event in self.event_queue 
                if event.get('source_ip') == ip_address
            ]
            
            # Combine and return most recent
            all_events = logs + queue_events
            all_events.sort(key=lambda x: x.get('timestamp', ''), reverse=True)
            
            return all_events[:limit]
            
        except Exception as e:
            logger.error(f"Error getting recent events by IP: {e}")
            return []


# Convenience function for creating event processor
def create_event_processor(intrusion_detector, anomaly_detector, ips_system, logging_system):
    """Create and return an EventProcessor instance"""
    return EventProcessor(intrusion_detector, anomaly_detector, ips_system, logging_system)


# Example usage and testing
if __name__ == "__main__":
    print("=== Event Processor Test ===")
    
    # This would normally be called from the Flask app
    print("Event processor module loaded successfully")
    print("Use create_event_processor() to initialize with system components")
    print("Available methods:")
    print("  - process_packet_event()")
    print("  - process_request_event()")
    print("  - process_custom_event()")
    print("  - get_dashboard_alerts()")
    print("  - get_processing_statistics()")
