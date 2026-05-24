"""
Simple Anomaly Detection Module
Detects unusual behavior patterns using threshold-based logic
"""

import time
import logging
from datetime import datetime, timedelta
from collections import defaultdict, deque
import json
import os

class AnomalyDetector:
    """
    Simple threshold-based anomaly detection system
    """
    
    def __init__(self, log_file='logs/anomaly.log', config_file='config/anomaly_config.json'):
        """
        Initialize the anomaly detector
        
        Args:
            log_file (str): Path to the anomaly log file
            config_file (str): Path to configuration file
        """
        self.log_file = log_file
        self.config_file = config_file
        self.setup_logging()
        self.load_config()
        
        # Tracking data structures
        self.request_history = defaultdict(deque)  # IP -> deque of timestamps
        self.endpoint_requests = defaultdict(lambda: defaultdict(int))  # endpoint -> IP -> count
        self.user_sessions = defaultdict(list)  # user -> list of session activities
        self.global_request_rate = deque(maxlen=1000)  # Global request timestamps
        
        # Anomaly counters
        self.anomaly_counts = defaultdict(int)
        self.last_cleanup = time.time()
        self.cleanup_interval = 300  # 5 minutes
    
    def setup_logging(self):
        """Setup logging configuration"""
        os.makedirs(os.path.dirname(self.log_file), exist_ok=True)
        
        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s - %(levelname)s - %(message)s',
            handlers=[
                logging.FileHandler(self.log_file),
                logging.StreamHandler()
            ]
        )
        
        self.logger = logging.getLogger(__name__)
        self.logger.info("Anomaly Detection System initialized")
    
    def load_config(self):
        """Load configuration from file or use defaults"""
        default_config = {
            'high_frequency_threshold': 50,      # requests per minute
            'burst_threshold': 20,               # requests in 10 seconds
            'unusual_time_threshold': 10,        # requests in unusual hours
            'endpoint_abuse_threshold': 30,      # requests to same endpoint per minute
            'global_load_threshold': 1000,       # total requests per minute
            'session_activity_threshold': 100,   # actions per session
            'time_windows': {
                'minute': 60,
                'ten_seconds': 10,
                'hour': 3600
            },
            'unusual_hours': {
                'start': 22,  # 10 PM
                'end': 6     # 6 AM
            }
        }
        
        try:
            if os.path.exists(self.config_file):
                with open(self.config_file, 'r') as f:
                    self.config = json.load(f)
            else:
                self.config = default_config
                self.save_config()
        except Exception as e:
            self.logger.warning(f"Error loading config: {e}. Using defaults.")
            self.config = default_config
    
    def save_config(self):
        """Save current configuration to file"""
        os.makedirs(os.path.dirname(self.config_file), exist_ok=True)
        try:
            with open(self.config_file, 'w') as f:
                json.dump(self.config, f, indent=2)
        except Exception as e:
            self.logger.error(f"Error saving config: {e}")
    
    def update_threshold(self, threshold_name, value):
        """
        Update a threshold value
        
        Args:
            threshold_name (str): Name of the threshold
            value (int/float): New threshold value
        """
        if threshold_name in self.config:
            self.config[threshold_name] = value
            self.save_config()
            self.logger.info(f"Updated {threshold_name} to {value}")
        else:
            self.logger.warning(f"Unknown threshold: {threshold_name}")
    
    def process_request(self, source_ip, endpoint, timestamp=None, user_id=None, user_agent=None):
        """
        Process a request for anomaly detection
        
        Args:
            source_ip (str): Source IP address
            endpoint (str): Request endpoint
            timestamp (float): Unix timestamp (current time if None)
            user_id (str): User identifier (optional)
            user_agent (str): User agent string (optional)
        
        Returns:
            list: List of detected anomalies
        """
        if timestamp is None:
            timestamp = time.time()
        
        anomalies = []
        
        # Periodic cleanup
        if time.time() - self.last_cleanup > self.cleanup_interval:
            self.cleanup_old_data()
            self.last_cleanup = time.time()
        
        # Track the request
        self.track_request(source_ip, endpoint, timestamp, user_id)
        
        # Run anomaly detection algorithms
        high_freq_anomaly = self.detect_high_frequency_requests(source_ip, timestamp)
        if high_freq_anomaly:
            anomalies.append(high_freq_anomaly)
        
        burst_anomaly = self.detect_burst_requests(source_ip, timestamp)
        if burst_anomaly:
            anomalies.append(burst_anomaly)
        
        unusual_time_anomaly = self.detect_unusual_time_activity(source_ip, timestamp)
        if unusual_time_anomaly:
            anomalies.append(unusual_time_anomaly)
        
        endpoint_abuse_anomaly = self.detect_endpoint_abuse(source_ip, endpoint, timestamp)
        if endpoint_abuse_anomaly:
            anomalies.append(endpoint_abuse_anomaly)
        
        global_load_anomaly = self.detect_global_load(timestamp)
        if global_load_anomaly:
            anomalies.append(global_load_anomaly)
        
        if user_id:
            session_anomaly = self.detect_session_anomaly(user_id, timestamp)
            if session_anomaly:
                anomalies.append(session_anomaly)
        
        return anomalies
    
    def track_request(self, source_ip, endpoint, timestamp, user_id=None):
        """Track request for analysis"""
        self.request_history[source_ip].append(timestamp)
        self.endpoint_requests[endpoint][source_ip] += 1
        self.global_request_rate.append(timestamp)
        
        if user_id:
            self.user_sessions[user_id].append({
                'timestamp': timestamp,
                'ip': source_ip,
                'endpoint': endpoint
            })
    
    def detect_high_frequency_requests(self, source_ip, current_time):
        """
        Detect unusually high request frequency from a single IP
        
        Args:
            source_ip (str): Source IP address
            current_time (float): Current timestamp
        
        Returns:
            dict: Anomaly information if detected, None otherwise
        """
        cutoff_time = current_time - self.config['time_windows']['minute']
        recent_requests = 0
        
        for timestamp in self.request_history[source_ip]:
            if timestamp > cutoff_time:
                recent_requests += 1
        
        if recent_requests >= self.config['high_frequency_threshold']:
            anomaly = {
                'anomaly_type': 'High Frequency Requests',
                'source_ip': source_ip,
                'severity': 'medium',
                'timestamp': datetime.fromtimestamp(current_time).isoformat(),
                'description': f'High request frequency: {recent_requests} requests per minute',
                'details': {
                    'requests_per_minute': recent_requests,
                    'threshold': self.config['high_frequency_threshold'],
                    'time_window': '1 minute'
                }
            }
            
            self.log_anomaly(anomaly)
            return anomaly
        
        return None
    
    def detect_burst_requests(self, source_ip, current_time):
        """
        Detect burst of requests in very short time window
        
        Args:
            source_ip (str): Source IP address
            current_time (float): Current timestamp
        
        Returns:
            dict: Anomaly information if detected, None otherwise
        """
        cutoff_time = current_time - self.config['time_windows']['ten_seconds']
        recent_requests = 0
        
        for timestamp in self.request_history[source_ip]:
            if timestamp > cutoff_time:
                recent_requests += 1
        
        if recent_requests >= self.config['burst_threshold']:
            anomaly = {
                'anomaly_type': 'Burst Requests',
                'source_ip': source_ip,
                'severity': 'high',
                'timestamp': datetime.fromtimestamp(current_time).isoformat(),
                'description': f'Burst activity: {recent_requests} requests in 10 seconds',
                'details': {
                    'requests_in_10s': recent_requests,
                    'threshold': self.config['burst_threshold'],
                    'time_window': '10 seconds'
                }
            }
            
            self.log_anomaly(anomaly)
            return anomaly
        
        return None
    
    def detect_unusual_time_activity(self, source_ip, current_time):
        """
        Detect activity during unusual hours
        
        Args:
            source_ip (str): Source IP address
            current_time (float): Current timestamp
        
        Returns:
            dict: Anomaly information if detected, None otherwise
        """
        current_hour = datetime.fromtimestamp(current_time).hour
        unusual_start = self.config['unusual_hours']['start']
        unusual_end = self.config['unusual_hours']['end']
        
        # Check if current time is in unusual hours
        is_unusual = False
        if unusual_start > unusual_end:  # Overnight range (e.g., 22:00 to 06:00)
            is_unusual = current_hour >= unusual_start or current_hour < unusual_end
        else:  # Normal range
            is_unusual = unusual_start <= current_hour < unusual_end
        
        if is_unusual:
            # Count requests in unusual hours
            cutoff_time = current_time - self.config['time_windows']['hour']
            unusual_requests = 0
            
            for timestamp in self.request_history[source_ip]:
                if timestamp > cutoff_time:
                    req_hour = datetime.fromtimestamp(timestamp).hour
                    if unusual_start > unusual_end:
                        if req_hour >= unusual_start or req_hour < unusual_end:
                            unusual_requests += 1
                    else:
                        if unusual_start <= req_hour < unusual_end:
                            unusual_requests += 1
            
            if unusual_requests >= self.config['unusual_time_threshold']:
                anomaly = {
                    'anomaly_type': 'Unusual Time Activity',
                    'source_ip': source_ip,
                    'severity': 'low',
                    'timestamp': datetime.fromtimestamp(current_time).isoformat(),
                    'description': f'Unusual time activity: {unusual_requests} requests during off-hours',
                    'details': {
                        'unusual_requests': unusual_requests,
                        'threshold': self.config['unusual_time_threshold'],
                        'current_hour': current_hour,
                        'unusual_hours': f"{unusual_start}:00 - {unusual_end}:00"
                    }
                }
                
                self.log_anomaly(anomaly)
                return anomaly
        
        return None
    
    def detect_endpoint_abuse(self, source_ip, endpoint, current_time):
        """
        Detect abuse of specific endpoints
        
        Args:
            source_ip (str): Source IP address
            endpoint (str): Request endpoint
            current_time (float): Current timestamp
        
        Returns:
            dict: Anomaly information if detected, None otherwise
        """
        # Count requests to this endpoint from this IP in the last minute
        cutoff_time = current_time - self.config['time_windows']['minute']
        recent_endpoint_requests = 0
        
        # Simple count - in production, track timestamps per endpoint/IP
        if endpoint in self.endpoint_requests:
            recent_endpoint_requests = self.endpoint_requests[endpoint][source_ip]
        
        if recent_endpoint_requests >= self.config['endpoint_abuse_threshold']:
            anomaly = {
                'anomaly_type': 'Endpoint Abuse',
                'source_ip': source_ip,
                'severity': 'medium',
                'timestamp': datetime.fromtimestamp(current_time).isoformat(),
                'description': f'Endpoint abuse: {recent_endpoint_requests} requests to {endpoint}',
                'details': {
                    'endpoint': endpoint,
                    'requests_per_minute': recent_endpoint_requests,
                    'threshold': self.config['endpoint_abuse_threshold']
                }
            }
            
            self.log_anomaly(anomaly)
            return anomaly
        
        return None
    
    def detect_global_load(self, current_time):
        """
        Detect unusually high global system load
        
        Args:
            current_time (float): Current timestamp
        
        Returns:
            dict: Anomaly information if detected, None otherwise
        """
        cutoff_time = current_time - self.config['time_windows']['minute']
        recent_global_requests = 0
        
        for timestamp in self.global_request_rate:
            if timestamp > cutoff_time:
                recent_global_requests += 1
        
        if recent_global_requests >= self.config['global_load_threshold']:
            anomaly = {
                'anomaly_type': 'High Global Load',
                'source_ip': 'Multiple',
                'severity': 'high',
                'timestamp': datetime.fromtimestamp(current_time).isoformat(),
                'description': f'High global load: {recent_global_requests} requests per minute',
                'details': {
                    'global_requests_per_minute': recent_global_requests,
                    'threshold': self.config['global_load_threshold']
                }
            }
            
            self.log_anomaly(anomaly)
            return anomaly
        
        return None
    
    def detect_session_anomaly(self, user_id, current_time):
        """
        Detect anomalous user session activity
        
        Args:
            user_id (str): User identifier
            current_time (float): Current timestamp
        
        Returns:
            dict: Anomaly information if detected, None otherwise
        """
        if user_id not in self.user_sessions:
            return None
        
        # Count recent session activities
        cutoff_time = current_time - self.config['time_windows']['hour']
        recent_activities = 0
        
        for activity in self.user_sessions[user_id]:
            if activity['timestamp'] > cutoff_time:
                recent_activities += 1
        
        if recent_activities >= self.config['session_activity_threshold']:
            anomaly = {
                'anomaly_type': 'Session Anomaly',
                'source_ip': 'User Session',
                'severity': 'medium',
                'timestamp': datetime.fromtimestamp(current_time).isoformat(),
                'description': f'Unusual session activity: {recent_activities} actions per hour',
                'details': {
                    'user_id': user_id,
                    'activities_per_hour': recent_activities,
                    'threshold': self.config['session_activity_threshold']
                }
            }
            
            self.log_anomaly(anomaly)
            return anomaly
        
        return None
    
    def log_anomaly(self, anomaly):
        """
        Log detected anomaly to file and system log
        
        Args:
            anomaly (dict): Anomaly information
        """
        # Create log entry
        log_entry = {
            'timestamp': anomaly['timestamp'],
            'anomaly_type': anomaly['anomaly_type'],
            'source_ip': anomaly['source_ip'],
            'severity': anomaly['severity'],
            'description': anomaly['description'],
            'details': anomaly.get('details', {})
        }
        
        # Log to file
        with open(self.log_file, 'a') as f:
            f.write(json.dumps(log_entry) + '\n')
        
        # Log to system logger
        self.logger.warning(f"ANOMALY DETECTED: {anomaly['anomaly_type']} from {anomaly['source_ip']} - {anomaly['description']}")
        
        # Update anomaly counters
        self.anomaly_counts[anomaly['anomaly_type']] += 1
    
    def cleanup_old_data(self):
        """Remove old data to prevent memory leaks"""
        current_time = time.time()
        cutoff_time = current_time - 3600  # Remove data older than 1 hour
        
        # Clean request history
        for ip in list(self.request_history.keys()):
            self.request_history[ip] = deque(
                [t for t in self.request_history[ip] if t > cutoff_time],
                maxlen=1000
            )
            
            # Remove IPs with no recent activity
            if len(self.request_history[ip]) == 0:
                del self.request_history[ip]
        
        # Clean user sessions
        for user_id in list(self.user_sessions.keys()):
            self.user_sessions[user_id] = [
                activity for activity in self.user_sessions[user_id] 
                if activity['timestamp'] > cutoff_time
            ]
            
            if len(self.user_sessions[user_id]) == 0:
                del self.user_sessions[user_id]
    
    def get_anomaly_statistics(self):
        """
        Get anomaly detection statistics
        
        Returns:
            dict: Statistics about detected anomalies
        """
        stats = {
            'total_anomalies': sum(self.anomaly_counts.values()),
            'anomaly_types': dict(self.anomaly_counts),
            'ips_tracked': len(self.request_history),
            'users_tracked': len(self.user_sessions),
            'endpoints_tracked': len(self.endpoint_requests),
            'current_thresholds': {
                'high_frequency': self.config['high_frequency_threshold'],
                'burst': self.config['burst_threshold'],
                'unusual_time': self.config['unusual_time_threshold'],
                'endpoint_abuse': self.config['endpoint_abuse_threshold'],
                'global_load': self.config['global_load_threshold'],
                'session_activity': self.config['session_activity_threshold']
            }
        }
        
        return stats
    
    def get_ip_anomaly_summary(self, source_ip):
        """
        Get anomaly summary for a specific IP
        
        Args:
            source_ip (str): IP address to analyze
        
        Returns:
            dict: Anomaly summary for the IP
        """
        if source_ip not in self.request_history:
            return {'error': 'IP not found in tracking data'}
        
        current_time = time.time()
        minute_ago = current_time - 60
        hour_ago = current_time - 3600
        
        requests_last_minute = sum(1 for t in self.request_history[source_ip] if t > minute_ago)
        requests_last_hour = sum(1 for t in self.request_history[source_ip] if t > hour_ago)
        
        summary = {
            'ip': source_ip,
            'total_requests': len(self.request_history[source_ip]),
            'requests_last_minute': requests_last_minute,
            'requests_last_hour': requests_last_hour,
            'risk_level': self.assess_ip_risk(source_ip),
            'first_seen': datetime.fromtimestamp(min(self.request_history[source_ip])).isoformat(),
            'last_seen': datetime.fromtimestamp(max(self.request_history[source_ip])).isoformat()
        }
        
        return summary
    
    def assess_ip_risk(self, source_ip):
        """
        Assess risk level for an IP based on activity patterns
        
        Args:
            source_ip (str): IP address to assess
        
        Returns:
            str: Risk level (low, medium, high)
        """
        if source_ip not in self.request_history:
            return 'unknown'
        
        current_time = time.time()
        minute_ago = current_time - 60
        requests_last_minute = sum(1 for t in self.request_history[source_ip] if t > minute_ago)
        
        if requests_last_minute >= self.config['burst_threshold']:
            return 'high'
        elif requests_last_minute >= self.config['high_frequency_threshold'] / 2:
            return 'medium'
        else:
            return 'low'


# Convenience functions for standalone usage
def detect_high_frequency_requests(requests, threshold=50, time_window=60):
    """
    Standalone high frequency request detection
    
    Args:
        requests (list): List of request data (ip, timestamp)
        threshold (int): Requests per minute threshold
        time_window (int): Time window in seconds
    
    Returns:
        list: List of detected anomalies
    """
    detector = AnomalyDetector()
    detector.config['high_frequency_threshold'] = threshold
    detector.config['time_windows']['minute'] = time_window
    
    anomalies = []
    for request in requests:
        ip, timestamp = request
        request_anomalies = detector.process_request(ip, '/test', timestamp)
        anomalies.extend(request_anomalies)
    
    return anomalies


if __name__ == "__main__":
    # Example usage and testing
    print("=== Anomaly Detection System Test ===\n")
    
    # Create detector
    detector = AnomalyDetector()
    
    # Simulate normal traffic
    print("Simulating normal traffic...")
    normal_ip = "192.168.1.10"
    current_time = time.time()
    
    for i in range(10):
        anomalies = detector.process_request(normal_ip, '/api/data', current_time + i * 10)
        if anomalies:
            for anomaly in anomalies:
                print(f"Normal traffic anomaly: {anomaly['anomaly_type']}")
    
    # Simulate high frequency traffic
    print("\nSimulating high frequency traffic...")
    high_freq_ip = "192.168.1.20"
    
    for i in range(60):  # 60 requests in quick succession
        anomalies = detector.process_request(high_freq_ip, '/api/data', current_time + i * 0.5)
        if anomalies:
            for anomaly in anomalies:
                print(f"High freq anomaly: {anomaly['anomaly_type']} - {anomaly['description']}")
    
    # Simulate burst traffic
    print("\nSimulating burst traffic...")
    burst_ip = "192.168.1.30"
    
    for i in range(25):  # 25 requests in 5 seconds
        anomalies = detector.process_request(burst_ip, '/api/login', current_time + i * 0.2)
        if anomalies:
            for anomaly in anomalies:
                print(f"Burst anomaly: {anomaly['anomaly_type']} - {anomaly['description']}")
    
    # Print statistics
    print("\nAnomaly Detection Statistics:")
    stats = detector.get_anomaly_statistics()
    for key, value in stats.items():
        print(f"{key}: {value}")
    
    print("\nAnomaly Detection System test completed!")
