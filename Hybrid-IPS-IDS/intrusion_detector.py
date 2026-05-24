"""
Signature-Based Intrusion Detection Module
Detects various types of network attacks using rule-based logic
"""

import time
import logging
from datetime import datetime, timedelta
from collections import defaultdict, deque
import json
import os

class IntrusionDetector:
    """
    Signature-based intrusion detection system for identifying common attack patterns
    """
    
    def __init__(self, log_file='logs/detection.log'):
        """
        Initialize the intrusion detector
        
        Args:
            log_file (str): Path to the detection log file
        """
        self.log_file = log_file
        self.setup_logging()
        
        # Tracking data structures for detection
        self.ip_port_requests = defaultdict(lambda: defaultdict(int))  # IP -> port -> count
        self.ip_request_times = defaultdict(deque)  # IP -> list of timestamps
        self.failed_logins = defaultdict(int)  # IP -> failed login count
        self.suspicious_patterns = defaultdict(list)  # IP -> list of suspicious activities
        
        # Detection thresholds (configurable)
        self.port_scan_threshold = 10  # Number of different ports to trigger port scan detection
        self.port_scan_time_window = 60  # Time window in seconds
        self.bruteforce_threshold = 5  # Failed attempts to trigger bruteforce detection
        self.bruteforce_time_window = 300  # 5 minutes
        self.request_rate_threshold = 100  # Requests per minute
        self.suspicious_request_threshold = 50  # Total requests to consider suspicious
        
        # Clean old data periodically
        self.last_cleanup = time.time()
        self.cleanup_interval = 300  # 5 minutes
    
    def setup_logging(self):
        """Setup logging configuration"""
        # Create logs directory if it doesn't exist
        os.makedirs(os.path.dirname(self.log_file), exist_ok=True)
        
        # Configure logging
        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s - %(levelname)s - %(message)s',
            handlers=[
                logging.FileHandler(self.log_file),
                logging.StreamHandler()
            ]
        )
        
        self.logger = logging.getLogger(__name__)
        self.logger.info("Intrusion Detection System initialized")
    
    def process_packet(self, source_ip, destination_port, timestamp=None, request_data=None):
        """
        Process a network packet for intrusion detection
        
        Args:
            source_ip (str): Source IP address
            destination_port (int): Destination port
            timestamp (float): Unix timestamp (current time if None)
            request_data (dict): Additional request information
        
        Returns:
            list: List of detected threats
        """
        if timestamp is None:
            timestamp = time.time()
        
        threats = []
        
        # Periodic cleanup of old data
        if time.time() - self.last_cleanup > self.cleanup_interval:
            self.cleanup_old_data()
            self.last_cleanup = time.time()
        
        # Track the request
        self.track_request(source_ip, destination_port, timestamp)
        
        # Run detection algorithms
        port_scan_threat = self.detect_port_scan(source_ip, timestamp)
        if port_scan_threat:
            threats.append(port_scan_threat)
        
        bruteforce_threat = self.detect_bruteforce(source_ip, timestamp, request_data)
        if bruteforce_threat:
            threats.append(bruteforce_threat)
        
        suspicious_threat = self.detect_suspicious_activity(source_ip, timestamp)
        if suspicious_threat:
            threats.append(suspicious_threat)
        
        return threats
    
    def track_request(self, source_ip, destination_port, timestamp):
        """Track incoming requests for analysis"""
        self.ip_port_requests[source_ip][destination_port] += 1
        self.ip_request_times[source_ip].append(timestamp)
    
    def detect_port_scan(self, source_ip, current_time):
        """
        Detect port scanning activity
        
        Args:
            source_ip (str): Source IP address
            current_time (float): Current timestamp
        
        Returns:
            dict: Threat information if port scan detected, None otherwise
        """
        # Get recent port access for this IP
        recent_ports = set()
        cutoff_time = current_time - self.port_scan_time_window
        
        # Count unique ports accessed in the time window
        for port, count in self.ip_port_requests[source_ip].items():
            if count > 0:  # Simplified - in real implementation, track timestamps per port
                recent_ports.add(port)
        
        # Check if threshold is exceeded
        if len(recent_ports) >= self.port_scan_threshold:
            threat = {
                'attack_type': 'Port Scan',
                'source_ip': source_ip,
                'severity': 'medium',
                'timestamp': datetime.fromtimestamp(current_time).isoformat(),
                'description': f'Port scan detected: {len(recent_ports)} different ports scanned',
                'details': {
                    'ports_scanned': list(recent_ports),
                    'threshold': self.port_scan_threshold,
                    'time_window': self.port_scan_time_window
                }
            }
            
            self.log_threat(threat)
            return threat
        
        return None
    
    def detect_bruteforce(self, source_ip, current_time, request_data=None):
        """
        Detect brute force attacks
        
        Args:
            source_ip (str): Source IP address
            current_time (float): Current timestamp
            request_data (dict): Request information including login attempts
        
        Returns:
            dict: Threat information if brute force detected, None otherwise
        """
        # Check if this is a failed login attempt
        is_failed_login = False
        if request_data and isinstance(request_data, dict):
            is_failed_login = request_data.get('failed_login', False)
        
        if is_failed_login:
            self.failed_logins[source_ip] += 1
        
        # Count recent failed attempts
        recent_failures = 0
        cutoff_time = current_time - self.bruteforce_time_window
        
        # Simplified - in real implementation, track timestamps per failure
        if self.failed_logins[source_ip] >= self.bruteforce_threshold:
            threat = {
                'attack_type': 'Brute Force Attack',
                'source_ip': source_ip,
                'severity': 'high',
                'timestamp': datetime.fromtimestamp(current_time).isoformat(),
                'description': f'Brute force attack detected: {self.failed_logins[source_ip]} failed attempts',
                'details': {
                    'failed_attempts': self.failed_logins[source_ip],
                    'threshold': self.bruteforce_threshold,
                    'time_window': self.bruteforce_time_window
                }
            }
            
            self.log_threat(threat)
            return threat
        
        return None
    
    def detect_suspicious_activity(self, source_ip, current_time):
        """
        Detect suspicious repeated requests
        
        Args:
            source_ip (str): Source IP address
            current_time (float): Current timestamp
        
        Returns:
            dict: Threat information if suspicious activity detected, None otherwise
        """
        # Count requests in the last minute
        recent_requests = 0
        cutoff_time = current_time - 60  # 1 minute
        
        # Count recent requests (simplified)
        if source_ip in self.ip_request_times:
            recent_requests = len(self.ip_request_times[source_ip])
        
        # Check request rate threshold
        if recent_requests >= self.request_rate_threshold:
            threat = {
                'attack_type': 'Suspicious Activity',
                'source_ip': source_ip,
                'severity': 'low',
                'timestamp': datetime.fromtimestamp(current_time).isoformat(),
                'description': f'High request rate detected: {recent_requests} requests per minute',
                'details': {
                    'requests_per_minute': recent_requests,
                    'threshold': self.request_rate_threshold,
                    'total_requests': sum(self.ip_port_requests[source_ip].values())
                }
            }
            
            self.log_threat(threat)
            return threat
        
        return None
    
    def detect_distributed_attack(self, current_time):
        """
        Detect distributed attacks (multiple IPs attacking simultaneously)
        
        Args:
            current_time (float): Current timestamp
        
        Returns:
            dict: Threat information if distributed attack detected, None otherwise
        """
        # Count active attacking IPs
        active_attackers = 0
        cutoff_time = current_time - 300  # 5 minutes
        
        for ip, request_times in self.ip_request_times.items():
            if len(request_times) > 10:  # Simplified threshold
                active_attackers += 1
        
        if active_attackers >= 5:  # Threshold for distributed attack
            threat = {
                'attack_type': 'Distributed Attack',
                'source_ip': 'Multiple',
                'severity': 'high',
                'timestamp': datetime.fromtimestamp(current_time).isoformat(),
                'description': f'Distributed attack detected: {active_attackers} attacking IPs',
                'details': {
                    'attacking_ips': active_attackers,
                    'threshold': 5
                }
            }
            
            self.log_threat(threat)
            return threat
        
        return None
    
    def log_threat(self, threat):
        """
        Log detected threat to file and system log
        
        Args:
            threat (dict): Threat information
        """
        # Create log entry
        log_entry = {
            'timestamp': threat['timestamp'],
            'attack_type': threat['attack_type'],
            'source_ip': threat['source_ip'],
            'severity': threat['severity'],
            'description': threat['description'],
            'details': threat.get('details', {})
        }
        
        # Log to file
        with open(self.log_file, 'a') as f:
            f.write(json.dumps(log_entry) + '\n')
        
        # Log to system logger
        self.logger.warning(f"THREAT DETECTED: {threat['attack_type']} from {threat['source_ip']} - {threat['description']}")
        
        # Add to suspicious patterns for this IP
        self.suspicious_patterns[threat['source_ip']].append(log_entry)
    
    def cleanup_old_data(self):
        """Remove old data to prevent memory leaks"""
        current_time = time.time()
        cutoff_time = current_time - 3600  # Remove data older than 1 hour
        
        # Clean old request times
        for ip in list(self.ip_request_times.keys()):
            self.ip_request_times[ip] = deque(
                [t for t in self.ip_request_times[ip] if t > cutoff_time],
                maxlen=1000
            )
            
            # Remove IPs with no recent activity
            if len(self.ip_request_times[ip]) == 0:
                del self.ip_request_times[ip]
                if ip in self.ip_port_requests:
                    del self.ip_port_requests[ip]
                if ip in self.failed_logins:
                    del self.failed_logins[ip]
    
    def get_ip_statistics(self, source_ip):
        """
        Get statistics for a specific IP
        
        Args:
            source_ip (str): IP address to analyze
        
        Returns:
            dict: Statistics for the IP
        """
        stats = {
            'ip': source_ip,
            'total_requests': sum(self.ip_port_requests[source_ip].values()),
            'unique_ports': len(self.ip_port_requests[source_ip]),
            'failed_logins': self.failed_logins.get(source_ip, 0),
            'recent_requests': len(self.ip_request_times.get(source_ip, [])),
            'suspicious_activities': len(self.suspicious_patterns.get(source_ip, []))
        }
        
        return stats
    
    def get_all_statistics(self):
        """
        Get overall detection statistics
        
        Returns:
            dict: Overall system statistics
        """
        stats = {
            'total_ips_tracked': len(self.ip_port_requests),
            'total_requests': sum(sum(ports.values()) for ports in self.ip_port_requests.values()),
            'ips_with_failed_logins': len(self.failed_logins),
            'total_failed_logins': sum(self.failed_logins.values()),
            'suspicious_ips': len([ip for ip, activities in self.suspicious_patterns.items() if len(activities) > 0])
        }
        
        return stats


# Convenience functions for standalone usage
def detect_port_scan(packets, threshold=10, time_window=60):
    """
    Standalone port scan detection function
    
    Args:
        packets (list): List of packet data (ip, port, timestamp)
        threshold (int): Number of ports to trigger detection
        time_window (int): Time window in seconds
    
    Returns:
        list: List of detected port scans
    """
    detector = IntrusionDetector()
    detector.port_scan_threshold = threshold
    detector.port_scan_time_window = time_window
    
    threats = []
    for packet in packets:
        packet_threats = detector.process_packet(packet[0], packet[1], packet[2])
        threats.extend(packet_threats)
    
    return threats


def detect_bruteforce(login_attempts, threshold=5, time_window=300):
    """
    Standalone brute force detection function
    
    Args:
        login_attempts (list): List of login attempts (ip, timestamp, success)
        threshold (int): Failed attempts threshold
        time_window (int): Time window in seconds
    
    Returns:
        list: List of detected brute force attacks
    """
    detector = IntrusionDetector()
    detector.bruteforce_threshold = threshold
    detector.bruteforce_time_window = time_window
    
    threats = []
    for attempt in login_attempts:
        ip, timestamp, success = attempt
        request_data = {'failed_login': not success}
        packet_threats = detector.process_packet(ip, 22, timestamp, request_data)  # SSH port
        threats.extend(packet_threats)
    
    return threats


if __name__ == "__main__":
    # Example usage and testing
    print("Testing Intrusion Detection System...")
    
    # Create detector
    detector = IntrusionDetector()
    
    # Simulate port scan
    print("\nSimulating port scan...")
    source_ip = "192.168.1.100"
    current_time = time.time()
    
    for port in range(20, 35):  # 15 different ports
        threats = detector.process_packet(source_ip, port, current_time + port)
        if threats:
            print(f"Detected: {threats[0]['attack_type']} - {threats[0]['description']}")
    
    # Simulate brute force
    print("\nSimulating brute force attack...")
    attacker_ip = "192.168.1.200"
    for i in range(6):  # 6 failed attempts
        request_data = {'failed_login': True}
        threats = detector.process_packet(attacker_ip, 22, current_time + i*10, request_data)
        if threats:
            print(f"Detected: {threats[0]['attack_type']} - {threats[0]['description']}")
    
    # Print statistics
    print("\nDetection Statistics:")
    stats = detector.get_all_statistics()
    for key, value in stats.items():
        print(f"{key}: {value}")
    
    print("\nIntrusion Detection System test completed!")
