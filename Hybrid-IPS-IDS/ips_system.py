"""
Intrusion Prevention System (IPS) Module
Automatically blocks IP addresses based on alert thresholds and security policies
"""

import sqlite3
import json
import logging
import os
import subprocess
import platform
from datetime import datetime, timedelta
from typing import List, Dict, Optional

class IPSSystem:
    """
    Intrusion Prevention System with automatic IP blocking capabilities
    """
    
    def __init__(self, storage_type='sqlite', db_path='database/ips.db', json_path='logs/blocked_ips.json'):
        """
        Initialize the IPS system
        
        Args:
            storage_type (str): 'sqlite' or 'json' for storage backend
            db_path (str): Path to SQLite database file
            json_path (str): Path to JSON storage file
        """
        self.storage_type = storage_type
        self.db_path = db_path
        self.json_path = json_path
        self.setup_logging()
        
        # IPS configuration
        self.config = {
            'auto_block_enabled': True,
            'alert_threshold': 5,          # Block after 5 alerts
            'time_window_minutes': 60,     # Consider alerts in last hour
            'block_duration_hours': 24,    # Default block duration
            'max_blocked_ips': 10000,      # Maximum IPs to track
            'iptables_enabled': False,     # Enable actual iptables blocking
            'simulation_mode': True        # Simulation mode for testing
        }
        
        # Alert tracking for automatic blocking
        self.alert_counts = {}
        self.last_alert_times = {}
        
        # Initialize storage
        self.init_storage()
        
        # Check system capabilities
        self.check_system_capabilities()
        
        self.logger.info("IPS System initialized")
    
    def setup_logging(self):
        """Setup logging configuration"""
        os.makedirs('logs', exist_ok=True)
        
        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s - %(levelname)s - %(message)s',
            handlers=[
                logging.FileHandler('logs/ips.log'),
                logging.StreamHandler()
            ]
        )
        
        self.logger = logging.getLogger(__name__)
    
    def check_system_capabilities(self):
        """Check system capabilities for iptables integration"""
        if platform.system() == 'Linux':
            try:
                # Check if iptables is available
                result = subprocess.run(['which', 'iptables'], 
                                      capture_output=True, text=True)
                if result.returncode == 0:
                    self.config['iptables_available'] = True
                    self.logger.info("iptables is available for system-level blocking")
                else:
                    self.config['iptables_available'] = False
                    self.logger.warning("iptables not found, using simulation mode")
            except Exception as e:
                self.config['iptables_available'] = False
                self.logger.warning(f"Error checking iptables: {e}")
        else:
            self.config['iptables_available'] = False
            self.logger.info(f"Running on {platform.system()}, using simulation mode")
    
    def init_storage(self):
        """Initialize storage backend"""
        if self.storage_type == 'sqlite':
            self.init_sqlite_storage()
        elif self.storage_type == 'json':
            self.init_json_storage()
        else:
            raise ValueError(f"Unsupported storage type: {self.storage_type}")
    
    def init_sqlite_storage(self):
        """Initialize SQLite storage for blocked IPs"""
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Create blocked_ips table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS blocked_ips (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT UNIQUE NOT NULL,
                blocked_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                blocked_until TIMESTAMP,
                reason TEXT,
                alert_count INTEGER DEFAULT 0,
                permanent BOOLEAN DEFAULT FALSE,
                active BOOLEAN DEFAULT TRUE,
                unblocked_at TIMESTAMP NULL,
                unblock_reason TEXT NULL
            )
        ''')
        
        # Create ip_alerts table for tracking alerts
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS ip_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT NOT NULL,
                alert_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                alert_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                description TEXT,
                blocked BOOLEAN DEFAULT FALSE
            )
        ''')
        
        conn.commit()
        conn.close()
        self.logger.info("SQLite storage initialized")
    
    def init_json_storage(self):
        """Initialize JSON storage for blocked IPs"""
        os.makedirs(os.path.dirname(self.json_path), exist_ok=True)
        
        if not os.path.exists(self.json_path):
            # Initialize with empty structure
            initial_data = {
                'blocked_ips': {},
                'ip_alerts': {},
                'metadata': {
                    'created_at': datetime.now().isoformat(),
                    'version': '1.0'
                }
            }
            
            with open(self.json_path, 'w') as f:
                json.dump(initial_data, f, indent=2)
        
        self.logger.info("JSON storage initialized")
    
    def process_alert(self, ip_address: str, alert_type: str, severity: str, 
                     description: str = "") -> bool:
        """
        Process a security alert and potentially block the IP
        
        Args:
            ip_address (str): Source IP address
            alert_type (str): Type of alert
            severity (str): Alert severity (low, medium, high)
            description (str): Alert description
        
        Returns:
            bool: True if IP was blocked, False otherwise
        """
        if not self.config['auto_block_enabled']:
            return False
        
        # Record the alert
        self.record_alert(ip_address, alert_type, severity, description)
        
        # Check if IP should be blocked
        if self.should_block_ip(ip_address):
            return self.block_ip(ip_address, f"Automatic block: {self.config['alert_threshold']} alerts detected")
        
        return False
    
    def record_alert(self, ip_address: str, alert_type: str, severity: str, 
                    description: str = ""):
        """Record a security alert for an IP"""
        current_time = datetime.now()
        
        if self.storage_type == 'sqlite':
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute('''
                INSERT INTO ip_alerts (ip_address, alert_type, severity, description)
                VALUES (?, ?, ?, ?)
            ''', (ip_address, alert_type, severity, description))
            
            conn.commit()
            conn.close()
        
        elif self.storage_type == 'json':
            self._load_json_data()
            
            if ip_address not in self.json_data['ip_alerts']:
                self.json_data['ip_alerts'][ip_address] = []
            
            self.json_data['ip_alerts'][ip_address].append({
                'alert_type': alert_type,
                'severity': severity,
                'alert_time': current_time.isoformat(),
                'description': description
            })
            
            self._save_json_data()
        
        # Update in-memory tracking
        self.alert_counts[ip_address] = self.alert_counts.get(ip_address, 0) + 1
        self.last_alert_times[ip_address] = current_time
        
        self.logger.info(f"Alert recorded for {ip_address}: {alert_type} - {severity}")
    
    def should_block_ip(self, ip_address: str) -> bool:
        """
        Determine if an IP should be blocked based on alert thresholds
        
        Args:
            ip_address (str): IP address to check
        
        Returns:
            bool: True if IP should be blocked
        """
        # Get recent alert count
        recent_alerts = self.get_recent_alert_count(ip_address)
        
        # Check against threshold
        if recent_alerts >= self.config['alert_threshold']:
            self.logger.warning(f"IP {ip_address} exceeded alert threshold: {recent_alerts} alerts")
            return True
        
        # Check for high severity alerts
        high_severity_count = self.get_high_severity_alert_count(ip_address)
        if high_severity_count >= 2:  # Block after 2 high severity alerts
            self.logger.warning(f"IP {ip_address} has {high_severity_count} high severity alerts")
            return True
        
        return False
    
    def get_recent_alert_count(self, ip_address: str) -> int:
        """Get alert count for IP in the configured time window"""
        time_window = timedelta(minutes=self.config['time_window_minutes'])
        cutoff_time = datetime.now() - time_window
        
        if self.storage_type == 'sqlite':
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute('''
                SELECT COUNT(*) FROM ip_alerts 
                WHERE ip_address = ? AND alert_time > ?
            ''', (ip_address, cutoff_time))
            
            count = cursor.fetchone()[0]
            conn.close()
            return count
        
        elif self.storage_type == 'json':
            self._load_json_data()
            
            if ip_address not in self.json_data['ip_alerts']:
                return 0
            
            count = 0
            for alert in self.json_data['ip_alerts'][ip_address]:
                alert_time = datetime.fromisoformat(alert['alert_time'])
                if alert_time > cutoff_time:
                    count += 1
            
            return count
    
    def get_high_severity_alert_count(self, ip_address: str) -> int:
        """Get count of high severity alerts for IP"""
        if self.storage_type == 'sqlite':
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute('''
                SELECT COUNT(*) FROM ip_alerts 
                WHERE ip_address = ? AND severity = 'high'
            ''', (ip_address,))
            
            count = cursor.fetchone()[0]
            conn.close()
            return count
        
        elif self.storage_type == 'json':
            self._load_json_data()
            
            if ip_address not in self.json_data['ip_alerts']:
                return 0
            
            return sum(1 for alert in self.json_data['ip_alerts'][ip_address] 
                      if alert['severity'] == 'high')
    
    def block_ip(self, ip_address: str, reason: str = "", permanent: bool = False) -> bool:
        """
        Block an IP address
        
        Args:
            ip_address (str): IP address to block
            reason (str): Reason for blocking
            permanent (bool): Whether block is permanent
        
        Returns:
            bool: True if successfully blocked
        """
        if not self.is_valid_ip(ip_address):
            self.logger.error(f"Invalid IP address: {ip_address}")
            return False
        
        # Check if already blocked
        if self.is_ip_blocked(ip_address):
            self.logger.warning(f"IP {ip_address} is already blocked")
            return False
        
        # Calculate block duration
        blocked_until = None
        if not permanent:
            block_duration = timedelta(hours=self.config['block_duration_hours'])
            blocked_until = datetime.now() + block_duration
        
        # Store block information
        if self.storage_type == 'sqlite':
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute('''
                INSERT INTO blocked_ips 
                (ip_address, blocked_until, reason, alert_count, permanent)
                VALUES (?, ?, ?, ?, ?)
            ''', (ip_address, blocked_until, reason, 
                  self.get_recent_alert_count(ip_address), permanent))
            
            conn.commit()
            conn.close()
        
        elif self.storage_type == 'json':
            self._load_json_data()
            
            self.json_data['blocked_ips'][ip_address] = {
                'blocked_at': datetime.now().isoformat(),
                'blocked_until': blocked_until.isoformat() if blocked_until else None,
                'reason': reason,
                'alert_count': self.get_recent_alert_count(ip_address),
                'permanent': permanent,
                'active': True
            }
            
            self._save_json_data()
        
        # Apply system-level blocking if enabled
        if self.config['iptables_enabled'] and not self.config['simulation_mode']:
            self._apply_iptables_block(ip_address)
        
        self.logger.warning(f"IP {ip_address} blocked: {reason}")
        return True
    
    def unblock_ip(self, ip_address: str, reason: str = "") -> bool:
        """
        Unblock an IP address
        
        Args:
            ip_address (str): IP address to unblock
            reason (str): Reason for unblocking
        
        Returns:
            bool: True if successfully unblocked
        """
        if not self.is_ip_blocked(ip_address):
            self.logger.warning(f"IP {ip_address} is not blocked")
            return False
        
        # Update storage
        if self.storage_type == 'sqlite':
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute('''
                UPDATE blocked_ips 
                SET active = FALSE, unblocked_at = CURRENT_TIMESTAMP, unblock_reason = ?
                WHERE ip_address = ? AND active = TRUE
            ''', (reason, ip_address))
            
            conn.commit()
            conn.close()
        
        elif self.storage_type == 'json':
            self._load_json_data()
            
            if ip_address in self.json_data['blocked_ips']:
                self.json_data['blocked_ips'][ip_address]['active'] = False
                self.json_data['blocked_ips'][ip_address]['unblocked_at'] = datetime.now().isoformat()
                self.json_data['blocked_ips'][ip_address]['unblock_reason'] = reason
            
            self._save_json_data()
        
        # Remove system-level blocking if enabled
        if self.config['iptables_enabled'] and not self.config['simulation_mode']:
            self._remove_iptables_block(ip_address)
        
        self.logger.info(f"IP {ip_address} unblocked: {reason}")
        return True
    
    def get_blocked_ips(self, active_only: bool = True) -> List[Dict]:
        """
        Get list of blocked IP addresses
        
        Args:
            active_only (bool): Return only active blocks
        
        Returns:
            List[Dict]: List of blocked IP information
        """
        blocked_ips = []
        
        if self.storage_type == 'sqlite':
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            query = '''
                SELECT ip_address, blocked_at, blocked_until, reason, 
                       alert_count, permanent, active, unblocked_at, unblock_reason
                FROM blocked_ips
            '''
            
            if active_only:
                query += ' WHERE active = TRUE'
            
            cursor.execute(query)
            rows = cursor.fetchall()
            conn.close()
            
            for row in rows:
                blocked_ips.append({
                    'ip_address': row[0],
                    'blocked_at': row[1],
                    'blocked_until': row[2],
                    'reason': row[3],
                    'alert_count': row[4],
                    'permanent': row[5],
                    'active': row[6],
                    'unblocked_at': row[7],
                    'unblock_reason': row[8]
                })
        
        elif self.storage_type == 'json':
            self._load_json_data()
            
            for ip_address, data in self.json_data['blocked_ips'].items():
                if not active_only or data.get('active', True):
                    blocked_ips.append({
                        'ip_address': ip_address,
                        **data
                    })
        
        return blocked_ips
    
    def is_ip_blocked(self, ip_address: str) -> bool:
        """
        Check if an IP address is currently blocked
        
        Args:
            ip_address (str): IP address to check
        
        Returns:
            bool: True if IP is blocked
        """
        if self.storage_type == 'sqlite':
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute('''
                SELECT COUNT(*) FROM blocked_ips 
                WHERE ip_address = ? AND active = TRUE
            ''', (ip_address,))
            
            count = cursor.fetchone()[0]
            conn.close()
            return count > 0
        
        elif self.storage_type == 'json':
            self._load_json_data()
            
            if ip_address not in self.json_data['blocked_ips']:
                return False
            
            return self.json_data['blocked_ips'][ip_address].get('active', False)
    
    def cleanup_expired_blocks(self):
        """Remove expired blocks and cleanup old data"""
        current_time = datetime.now()
        expired_ips = []
        
        if self.storage_type == 'sqlite':
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            # Find expired non-permanent blocks
            cursor.execute('''
                SELECT ip_address FROM blocked_ips 
                WHERE blocked_until < ? AND permanent = FALSE AND active = TRUE
            ''', (current_time,))
            
            expired_ips = [row[0] for row in cursor.fetchall()]
            
            # Update expired blocks
            cursor.execute('''
                UPDATE blocked_ips 
                SET active = FALSE, unblocked_at = ?, unblock_reason = 'Block expired'
                WHERE blocked_until < ? AND permanent = FALSE AND active = TRUE
            ''', (current_time, current_time))
            
            conn.commit()
            conn.close()
        
        elif self.storage_type == 'json':
            self._load_json_data()
            
            for ip_address, data in self.json_data['blocked_ips'].items():
                if (data.get('active', False) and 
                    not data.get('permanent', False) and 
                    data.get('blocked_until')):
                    
                    blocked_until = datetime.fromisoformat(data['blocked_until'])
                    if blocked_until < current_time:
                        expired_ips.append(ip_address)
                        data['active'] = False
                        data['unblocked_at'] = current_time.isoformat()
                        data['unblock_reason'] = 'Block expired'
            
            self._save_json_data()
        
        # Remove system-level blocks for expired IPs
        for ip_address in expired_ips:
            if self.config['iptables_enabled'] and not self.config['simulation_mode']:
                self._remove_iptables_block(ip_address)
        
        if expired_ips:
            self.logger.info(f"Cleaned up {len(expired_ips)} expired blocks")
    
    def _apply_iptables_block(self, ip_address: str) -> bool:
        """Apply iptables rule to block IP (Linux only)"""
        if not self.config['iptables_available']:
            return False
        
        try:
            # Add iptables rule to block IP
            subprocess.run([
                'sudo', 'iptables', '-A', 'INPUT', '-s', ip_address, '-j', 'DROP'
            ], check=True, capture_output=True)
            
            self.logger.info(f"Applied iptables block for {ip_address}")
            return True
        except subprocess.CalledProcessError as e:
            self.logger.error(f"Failed to apply iptables block for {ip_address}: {e}")
            return False
        except Exception as e:
            self.logger.error(f"Error applying iptables block: {e}")
            return False
    
    def _remove_iptables_block(self, ip_address: str) -> bool:
        """Remove iptables rule to unblock IP (Linux only)"""
        if not self.config['iptables_available']:
            return False
        
        try:
            # Remove iptables rule
            subprocess.run([
                'sudo', 'iptables', '-D', 'INPUT', '-s', ip_address, '-j', 'DROP'
            ], check=True, capture_output=True)
            
            self.logger.info(f"Removed iptables block for {ip_address}")
            return True
        except subprocess.CalledProcessError as e:
            self.logger.error(f"Failed to remove iptables block for {ip_address}: {e}")
            return False
        except Exception as e:
            self.logger.error(f"Error removing iptables block: {e}")
            return False
    
    def enable_iptables_blocking(self, simulation_mode: bool = True):
        """
        Enable iptables blocking
        
        Args:
            simulation_mode (bool): If True, only simulate blocking
        """
        if self.config['iptables_available']:
            self.config['iptables_enabled'] = True
            self.config['simulation_mode'] = simulation_mode
            mode = "simulation" if simulation_mode else "actual"
            self.logger.info(f"iptables blocking enabled in {mode} mode")
        else:
            self.logger.warning("iptables not available, cannot enable system-level blocking")
    
    def disable_iptables_blocking(self):
        """Disable iptables blocking"""
        self.config['iptables_enabled'] = False
        self.logger.info("iptables blocking disabled")
    
    def update_config(self, key: str, value):
        """Update IPS configuration"""
        if key in self.config:
            self.config[key] = value
            self.logger.info(f"Updated config: {key} = {value}")
        else:
            self.logger.warning(f"Unknown config key: {key}")
    
    def get_ips_statistics(self):
        """Get comprehensive IPS statistics"""
        try:
            stats = {
                'blocked_count': len(self.get_blocked_ips()),
                'blocked_ips': [ip['ip_address'] for ip in self.get_blocked_ips()],
                'auto_block_enabled': self.config['auto_block_enabled'],
                'alert_threshold': self.config['alert_threshold'],
                'total_blocks': len(self.get_blocked_ips()),
                'auto_blocks': len([ip for ip in self.get_blocked_ips() if ip.get('permanent', False)]),
                'manual_blocks': len([ip for ip in self.get_blocked_ips() if not ip.get('permanent', False)])
            }
            return stats
        except Exception as e:
            self.logger.error(f"Error getting IPS statistics: {e}")
            return {}
    
    def manual_block(self, ip_address, reason="Manual block"):
        """Manually block an IP address"""
        try:
            if not self.is_ip_blocked(ip_address):
                self.block_ip(ip_address, reason, permanent=True)
                self.logger.info(f"Manually blocked IP: {ip_address} - {reason}")
                return True
            else:
                self.logger.warning(f"IP {ip_address} is already blocked")
                return False
        except Exception as e:
            self.logger.error(f"Error manually blocking IP {ip_address}: {e}")
            return False
    
    def manual_unblock(self, ip_address):
        """Manually unblock an IP address"""
        try:
            if self.is_ip_blocked(ip_address):
                self.unblock_ip(ip_address, "Manual unblock")
                self.logger.info(f"Manually unblocked IP: {ip_address}")
                return True
            else:
                self.logger.warning(f"IP {ip_address} is not currently blocked")
                return False
        except Exception as e:
            self.logger.error(f"Error manually unblocking IP {ip_address}: {e}")
            return False
        return stats
    
    def is_valid_ip(self, ip_address: str) -> bool:
        """Validate IP address format"""
        try:
            parts = ip_address.split('.')
            if len(parts) != 4:
                return False
            
            for part in parts:
                if not part.isdigit() or not 0 <= int(part) <= 255:
                    return False
            
            return True
        except:
            return False
    
    def _load_json_data(self):
        """Load JSON data from file"""
        try:
            with open(self.json_path, 'r') as f:
                self.json_data = json.load(f)
        except (FileNotFoundError, json.JSONDecodeError):
            self.json_data = {
                'blocked_ips': {},
                'ip_alerts': {},
                'metadata': {'created_at': datetime.now().isoformat()}
            }
    
    def _save_json_data(self):
        """Save JSON data to file"""
        try:
            with open(self.json_path, 'w') as f:
                json.dump(self.json_data, f, indent=2)
        except Exception as e:
            self.logger.error(f"Error saving JSON data: {e}")


# Convenience functions for standalone usage
def block_ip(ip_address: str, reason: str = "", permanent: bool = False) -> bool:
    """
    Standalone function to block an IP
    
    Args:
        ip_address (str): IP address to block
        reason (str): Reason for blocking
        permanent (bool): Whether block is permanent
    
    Returns:
        bool: True if successfully blocked
    """
    ips = IPSSystem()
    return ips.block_ip(ip_address, reason, permanent)


def unblock_ip(ip_address: str, reason: str = "") -> bool:
    """
    Standalone function to unblock an IP
    
    Args:
        ip_address (str): IP address to unblock
        reason (str): Reason for unblocking
    
    Returns:
        bool: True if successfully unblocked
    """
    ips = IPSSystem()
    return ips.unblock_ip(ip_address, reason)


def get_blocked_ips(active_only: bool = True) -> List[Dict]:
    """
    Standalone function to get blocked IPs
    
    Args:
        active_only (bool): Return only active blocks
    
    Returns:
        List[Dict]: List of blocked IP information
    """
    ips = IPSSystem()
    return ips.get_blocked_ips(active_only)


if __name__ == "__main__":
    # Example usage and testing
    print("=== IPS System Test ===\n")
    
    # Create IPS system
    ips = IPSSystem(storage_type='sqlite')
    
    # Test alert processing
    print("Testing alert processing...")
    test_ip = "192.168.1.100"
    
    # Generate multiple alerts to trigger automatic blocking
    for i in range(6):  # Above threshold of 5
        blocked = ips.process_alert(test_ip, "Port Scan", "medium", f"Test alert {i+1}")
        if blocked:
            print(f"IP {test_ip} automatically blocked after {i+1} alerts")
            break
    
    # Test manual blocking
    print("\nTesting manual blocking...")
    manual_ip = "192.168.1.200"
    success = ips.block_ip(manual_ip, "Manual test block")
    print(f"Manual block {'successful' if success else 'failed'}")
    
    # Test getting blocked IPs
    print("\nGetting blocked IPs...")
    blocked_ips = ips.get_blocked_ips()
    print(f"Total blocked IPs: {len(blocked_ips)}")
    for ip_info in blocked_ips:
        print(f"  {ip_info['ip_address']} - {ip_info['reason']}")
    
    # Test unblocking
    print("\nTesting unblocking...")
    success = ips.unblock_ip(manual_ip, "Test unblock")
    print(f"Unblock {'successful' if success else 'failed'}")
    
    # Print statistics
    print("\nIPS Statistics:")
    stats = ips.get_ips_statistics()
    for key, value in stats.items():
        print(f"{key}: {value}")
    
    print("\nIPS System test completed!")
