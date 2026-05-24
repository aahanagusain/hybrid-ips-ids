"""
IDS/IPS Logging System
A comprehensive logging system for storing and managing security events
"""

import sqlite3
import os
import json
from datetime import datetime, timedelta
from typing import List, Dict, Optional, Any
import logging

# Configure Python logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('logs/system.log'),
        logging.StreamHandler()
    ]
)

class IDSSLoggingSystem:
    """IDS/IPS Logging System with SQLite database and text file backup"""
    
    def __init__(self, db_path: str = 'database/ids_ips_logs.db', 
                 text_backup: bool = True, 
                 text_file_path: str = 'logs/security_events.log'):
        """
        Initialize the logging system
        
        Args:
            db_path: Path to SQLite database file
            text_backup: Whether to enable text file backup
            text_file_path: Path to text backup file
        """
        self.db_path = db_path
        self.text_backup = text_backup
        self.text_file_path = text_file_path
        
        # Ensure directories exist
        os.makedirs(os.path.dirname(db_path), exist_ok=True)
        os.makedirs(os.path.dirname(text_file_path), exist_ok=True)
        
        # Initialize database
        self._init_database()
        
        logging.info("IDS/IPS Logging System initialized")
    
    def _init_database(self):
        """Initialize the SQLite database with required tables"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            # Create security_logs table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS security_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                    ip_address TEXT NOT NULL,
                    attack_type TEXT NOT NULL,
                    severity TEXT DEFAULT 'medium',
                    description TEXT,
                    source_module TEXT,
                    blocked BOOLEAN DEFAULT FALSE,
                    raw_data TEXT,
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            
            # Create indexes for better performance
            cursor.execute('''
                CREATE INDEX IF NOT EXISTS idx_timestamp ON security_logs(timestamp)
            ''')
            
            cursor.execute('''
                CREATE INDEX IF NOT EXISTS idx_ip_address ON security_logs(ip_address)
            ''')
            
            cursor.execute('''
                CREATE INDEX IF NOT EXISTS idx_attack_type ON security_logs(attack_type)
            ''')
            
            cursor.execute('''
                CREATE INDEX IF NOT EXISTS idx_severity ON security_logs(severity)
            ''')
            
            conn.commit()
            conn.close()
            
            logging.info("Database initialized successfully")
            
        except sqlite3.Error as e:
            logging.error(f"Database initialization failed: {e}")
            raise
    
    def add_log(self, ip_address: str, attack_type: str, 
                severity: str = 'medium', description: str = None,
                source_module: str = None, blocked: bool = False,
                raw_data: Dict[str, Any] = None) -> bool:
        """
        Add a new log entry to the database and optional text file
        
        Args:
            ip_address: Source IP address
            attack_type: Type of attack/detection
            severity: Severity level (low, medium, high, critical)
            description: Detailed description of the event
            source_module: Module that generated the log
            blocked: Whether the attack was blocked
            raw_data: Additional raw data as dictionary
            
        Returns:
            bool: True if successful, False otherwise
        """
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            # Convert raw_data to JSON string if provided
            raw_data_json = json.dumps(raw_data) if raw_data else None
            
            # Insert log entry
            cursor.execute('''
                INSERT INTO security_logs 
                (ip_address, attack_type, severity, description, source_module, blocked, raw_data)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            ''', (ip_address, attack_type, severity, description, source_module, blocked, raw_data_json))
            
            log_id = cursor.lastrowid
            conn.commit()
            conn.close()
            
            # Add to text file backup if enabled
            if self.text_backup:
                self._add_to_text_backup(log_id, ip_address, attack_type, severity, 
                                       description, source_module, blocked)
            
            logging.info(f"Log entry added: {attack_type} from {ip_address}")
            return True
            
        except sqlite3.Error as e:
            logging.error(f"Failed to add log entry: {e}")
            return False
    
    def _add_to_text_backup(self, log_id: int, ip_address: str, attack_type: str,
                           severity: str, description: str, source_module: str, blocked: bool):
        """Add log entry to text file backup"""
        try:
            timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
            blocked_status = "BLOCKED" if blocked else "ALLOWED"
            
            log_entry = f"[{timestamp}] ID:{log_id} IP:{ip_address} TYPE:{attack_type} " \
                       f"SEV:{severity} STATUS:{blocked_status}"
            
            if source_module:
                log_entry += f" MODULE:{source_module}"
            
            if description:
                log_entry += f" DESC:{description}"
            
            log_entry += "\n"
            
            with open(self.text_file_path, 'a', encoding='utf-8') as f:
                f.write(log_entry)
                
        except Exception as e:
            logging.error(f"Failed to write to text backup: {e}")
    
    def get_logs(self, limit: int = 100, offset: int = 0, 
                 start_date: str = None, end_date: str = None,
                 severity: str = None, blocked: bool = None) -> List[Dict[str, Any]]:
        """
        Retrieve log entries from the database
        
        Args:
            limit: Maximum number of entries to return
            offset: Number of entries to skip
            start_date: Filter logs from this date (YYYY-MM-DD)
            end_date: Filter logs until this date (YYYY-MM-DD)
            severity: Filter by severity level
            blocked: Filter by blocked status
            
        Returns:
            List of log entries as dictionaries
        """
        try:
            conn = sqlite3.connect(self.db_path)
            conn.row_factory = sqlite3.Row  # Enable dictionary-like access
            cursor = conn.cursor()
            
            # Build query with filters
            query = "SELECT * FROM security_logs WHERE 1=1"
            params = []
            
            if start_date:
                query += " AND DATE(timestamp) >= ?"
                params.append(start_date)
            
            if end_date:
                query += " AND DATE(timestamp) <= ?"
                params.append(end_date)
            
            if severity:
                query += " AND severity = ?"
                params.append(severity)
            
            if blocked is not None:
                query += " AND blocked = ?"
                params.append(blocked)
            
            query += " ORDER BY timestamp DESC LIMIT ? OFFSET ?"
            params.extend([limit, offset])
            
            cursor.execute(query, params)
            rows = cursor.fetchall()
            
            # Convert to list of dictionaries
            logs = []
            for row in rows:
                log_dict = dict(row)
                # Parse raw_data if present
                if log_dict['raw_data']:
                    try:
                        log_dict['raw_data'] = json.loads(log_dict['raw_data'])
                    except json.JSONDecodeError:
                        log_dict['raw_data'] = None
                logs.append(log_dict)
            
            conn.close()
            return logs
            
        except sqlite3.Error as e:
            logging.error(f"Failed to retrieve logs: {e}")
            return []
    
    def filter_logs_by_type(self, attack_type: str, limit: int = 100, 
                          start_date: str = None, end_date: str = None) -> List[Dict[str, Any]]:
        """
        Filter logs by specific attack type
        
        Args:
            attack_type: Type of attack to filter by
            limit: Maximum number of entries to return
            start_date: Filter logs from this date (YYYY-MM-DD)
            end_date: Filter logs until this date (YYYY-MM-DD)
            
        Returns:
            List of filtered log entries
        """
        try:
            conn = sqlite3.connect(self.db_path)
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            
            query = "SELECT * FROM security_logs WHERE attack_type = ?"
            params = [attack_type]
            
            if start_date:
                query += " AND DATE(timestamp) >= ?"
                params.append(start_date)
            
            if end_date:
                query += " AND DATE(timestamp) <= ?"
                params.append(end_date)
            
            query += " ORDER BY timestamp DESC LIMIT ?"
            params.append(limit)
            
            cursor.execute(query, params)
            rows = cursor.fetchall()
            
            logs = []
            for row in rows:
                log_dict = dict(row)
                if log_dict['raw_data']:
                    try:
                        log_dict['raw_data'] = json.loads(log_dict['raw_data'])
                    except json.JSONDecodeError:
                        log_dict['raw_data'] = None
                logs.append(log_dict)
            
            conn.close()
            return logs
            
        except sqlite3.Error as e:
            logging.error(f"Failed to filter logs by type: {e}")
            return []
    
    def get_log_statistics(self) -> Dict[str, Any]:
        """
        Get comprehensive statistics about the logs
        
        Returns:
            Dictionary containing various statistics
        """
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            # Total logs
            total_logs = cursor.execute("SELECT COUNT(*) FROM security_logs").fetchone()[0]
            
            # Logs by attack type
            attack_types = cursor.execute('''
                SELECT attack_type, COUNT(*) as count 
                FROM security_logs 
                GROUP BY attack_type 
                ORDER BY count DESC
            ''').fetchall()
            
            # Logs by severity
            severities = cursor.execute('''
                SELECT severity, COUNT(*) as count 
                FROM security_logs 
                GROUP BY severity 
                ORDER BY count DESC
            ''').fetchall()
            
            # Logs by IP (top 10)
            top_ips = cursor.execute('''
                SELECT ip_address, COUNT(*) as count 
                FROM security_logs 
                GROUP BY ip_address 
                ORDER BY count DESC 
                LIMIT 10
            ''').fetchall()
            
            # Blocked vs allowed
            blocked_stats = cursor.execute('''
                SELECT 
                    SUM(CASE WHEN blocked = 1 THEN 1 ELSE 0 END) as blocked,
                    SUM(CASE WHEN blocked = 0 THEN 1 ELSE 0 END) as allowed
                FROM security_logs
            ''').fetchone()
            
            # Recent activity (last 24 hours)
            recent_activity = cursor.execute('''
                SELECT COUNT(*) as count 
                FROM security_logs 
                WHERE timestamp >= datetime('now', '-24 hours')
            ''').fetchone()[0]
            
            conn.close()
            
            return {
                'total_logs': total_logs,
                'attack_types': dict(attack_types),
                'severities': dict(severities),
                'top_ips': dict(top_ips),
                'blocked_count': blocked_stats[0] or 0,
                'allowed_count': blocked_stats[1] or 0,
                'recent_24h': recent_activity,
                'block_rate': round((blocked_stats[0] / total_logs * 100) if total_logs > 0 else 0, 2)
            }
            
        except sqlite3.Error as e:
            logging.error(f"Failed to get statistics: {e}")
            return {}
    
    def get_logs_by_ip(self, ip_address: str, limit: int = 50) -> List[Dict[str, Any]]:
        """
        Get all logs for a specific IP address
        
        Args:
            ip_address: IP address to search for
            limit: Maximum number of entries to return
            
        Returns:
            List of log entries for the specified IP
        """
        try:
            conn = sqlite3.connect(self.db_path)
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            
            cursor.execute('''
                SELECT * FROM security_logs 
                WHERE ip_address = ? 
                ORDER BY timestamp DESC 
                LIMIT ?
            ''', (ip_address, limit))
            
            rows = cursor.fetchall()
            
            logs = []
            for row in rows:
                log_dict = dict(row)
                if log_dict['raw_data']:
                    try:
                        log_dict['raw_data'] = json.loads(log_dict['raw_data'])
                    except json.JSONDecodeError:
                        log_dict['raw_data'] = None
                logs.append(log_dict)
            
            conn.close()
            return logs
            
        except sqlite3.Error as e:
            logging.error(f"Failed to get logs by IP: {e}")
            return []
    
    def cleanup_old_logs(self, days: int = 30) -> int:
        """
        Clean up logs older than specified number of days
        
        Args:
            days: Number of days to keep logs
            
        Returns:
            Number of logs deleted
        """
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute('''
                DELETE FROM security_logs 
                WHERE timestamp < datetime('now', '-{} days')
            '''.format(days))
            
            deleted_count = cursor.rowcount
            conn.commit()
            conn.close()
            
            logging.info(f"Cleaned up {deleted_count} old log entries")
            return deleted_count
            
        except sqlite3.Error as e:
            logging.error(f"Failed to cleanup old logs: {e}")
            return 0
    
    def export_logs_to_json(self, output_file: str = None, 
                           start_date: str = None, end_date: str = None) -> str:
        """
        Export logs to JSON file
        
        Args:
            output_file: Output file path (optional)
            start_date: Filter logs from this date
            end_date: Filter logs until this date
            
        Returns:
            Path to the exported file
        """
        if not output_file:
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            output_file = f'logs/security_logs_export_{timestamp}.json'
        
        logs = self.get_logs(limit=10000, start_date=start_date, end_date=end_date)
        
        export_data = {
            'export_timestamp': datetime.now().isoformat(),
            'total_logs': len(logs),
            'date_range': {
                'start': start_date,
                'end': end_date
            },
            'logs': logs
        }
        
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(export_data, f, indent=2, default=str)
        
        logging.info(f"Logs exported to {output_file}")
        return output_file


# Convenience functions for standalone usage
def add_log(ip_address: str, attack_type: str, severity: str = 'medium',
           description: str = None, source_module: str = None, 
           blocked: bool = False, raw_data: Dict[str, Any] = None) -> bool:
    """Convenience function to add a log entry"""
    logger = IDSSLoggingSystem()
    return logger.add_log(ip_address, attack_type, severity, description, 
                         source_module, blocked, raw_data)

def get_logs(limit: int = 100, offset: int = 0, start_date: str = None,
            end_date: str = None, severity: str = None, 
            blocked: bool = None) -> List[Dict[str, Any]]:
    """Convenience function to retrieve logs"""
    logger = IDSSLoggingSystem()
    return logger.get_logs(limit, offset, start_date, end_date, severity, blocked)

def filter_logs_by_type(attack_type: str, limit: int = 100, 
                        start_date: str = None, end_date: str = None) -> List[Dict[str, Any]]:
    """Convenience function to filter logs by attack type"""
    logger = IDSSLoggingSystem()
    return logger.filter_logs_by_type(attack_type, limit, start_date, end_date)


# Example usage and testing
if __name__ == "__main__":
    print("=== IDS/IPS Logging System Test ===")
    
    # Initialize logging system
    logger = IDSSLoggingSystem()
    
    # Test adding logs
    print("\nTesting add_log() function...")
    test_logs = [
        ("192.168.1.100", "Port Scan", "high", "Port scan detected on multiple ports", "intrusion_detector", True),
        ("10.0.0.50", "Brute Force", "medium", "SSH brute force attempt", "intrusion_detector", False),
        ("172.16.0.25", "DDoS Attack", "critical", "DDoS attack detected", "anomaly_detector", True),
        ("203.0.113.10", "SQL Injection", "high", "SQL injection attempt blocked", "ips_system", True),
    ]
    
    for ip, attack_type, severity, desc, module, blocked in test_logs:
        success = logger.add_log(
            ip_address=ip,
            attack_type=attack_type,
            severity=severity,
            description=desc,
            source_module=module,
            blocked=blocked,
            raw_data={"test": True, "module": module}
        )
        print(f"  {'✅' if success else '❌'} {attack_type} from {ip}")
    
    # Test getting logs
    print("\nTesting get_logs() function...")
    logs = logger.get_logs(limit=5)
    print(f"  Retrieved {len(logs)} log entries")
    for log in logs:
        print(f"    {log['timestamp']}: {log['attack_type']} from {log['ip_address']}")
    
    # Test filtering by type
    print("\nTesting filter_logs_by_type() function...")
    port_scan_logs = logger.filter_logs_by_type("Port Scan")
    print(f"  Found {len(port_scan_logs)} port scan logs")
    
    # Test statistics
    print("\nTesting log statistics...")
    stats = logger.get_log_statistics()
    print(f"  Total logs: {stats.get('total_logs', 0)}")
    print(f"  Attack types: {list(stats.get('attack_types', {}).keys())}")
    print(f"  Block rate: {stats.get('block_rate', 0)}%")
    
    print("\nLogging system test completed!")
    print(f"Database: {logger.db_path}")
    print(f"Text backup: {logger.text_file_path if logger.text_backup else 'Disabled'}")
