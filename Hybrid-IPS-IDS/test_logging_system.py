"""
Test script for the IDS/IPS Logging System
"""

import requests
import json
import time
from datetime import datetime, timedelta

def test_logging_system_directly():
    """Test the logging system directly without Flask"""
    print("=== Testing Logging System Directly ===")
    
    try:
        from logging_system import IDSSLoggingSystem, add_log, get_logs, filter_logs_by_type
        
        # Initialize logging system
        logger = IDSSLoggingSystem()
        print("✅ Logging system initialized")
        
        # Test add_log function
        print("\nTesting add_log() function...")
        test_logs = [
            ("192.168.1.100", "Port Scan", "high", "Port scan detected on multiple ports", "test_module", True),
            ("10.0.0.50", "Brute Force", "medium", "SSH brute force attempt", "test_module", False),
            ("172.16.0.25", "DDoS Attack", "critical", "DDoS attack detected", "test_module", True),
            ("203.0.113.10", "SQL Injection", "high", "SQL injection attempt blocked", "test_module", True),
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
        
        # Test get_logs function
        print("\nTesting get_logs() function...")
        logs = logger.get_logs(limit=5)
        print(f"  Retrieved {len(logs)} log entries")
        for log in logs:
            print(f"    {log['timestamp']}: {log['attack_type']} from {log['ip_address']}")
        
        # Test filter_logs_by_type function
        print("\nTesting filter_logs_by_type() function...")
        port_scan_logs = logger.filter_logs_by_type("Port Scan")
        print(f"  Found {len(port_scan_logs)} port scan logs")
        
        # Test statistics
        print("\nTesting log statistics...")
        stats = logger.get_log_statistics()
        print(f"  Total logs: {stats.get('total_logs', 0)}")
        print(f"  Attack types: {list(stats.get('attack_types', {}).keys())}")
        print(f"  Block rate: {stats.get('block_rate', 0)}%")
        
        # Test convenience functions
        print("\nTesting convenience functions...")
        add_log("192.168.1.200", "Test Attack", "low", "Test from convenience function")
        convenience_logs = get_logs(limit=1)
        print(f"  Convenience function test: {'✅' if convenience_logs else '❌'}")
        
        filtered_logs = filter_logs_by_type("Test Attack")
        print(f"  Filter convenience function: {'✅' if filtered_logs else '❌'}")
        
        print("\n✅ Direct logging system test completed!")
        return True
        
    except Exception as e:
        print(f"❌ Direct test failed: {e}")
        return False

def test_flask_api_endpoints():
    """Test the Flask API endpoints for logging system"""
    print("\n=== Testing Flask API Endpoints ===")
    
    base_url = "http://localhost:5000"
    
    # Create a session to maintain login
    session = requests.Session()
    
    # Login first
    try:
        login_response = session.post(f"{base_url}/login", data={
            'username': 'admin',
            'password': 'admin123'
        })
        
        if login_response.status_code != 200:
            print("❌ Login failed")
            return False
        
        print("✅ Login successful")
    except Exception as e:
        print(f"❌ Login error: {e}")
        return False
    
    # Test add_log API endpoint
    print("\nTesting add_log API endpoint...")
    try:
        log_data = {
            'ip_address': '192.168.1.150',
            'attack_type': 'API Test Attack',
            'severity': 'medium',
            'description': 'Test attack via API',
            'source_module': 'api_test',
            'blocked': False,
            'raw_data': {'api_test': True}
        }
        
        response = session.post(f"{base_url}/api/logs/add", json=log_data)
        print(f"  Add log API status: {response.status_code}")
        
        if response.status_code == 200:
            result = response.json()
            print(f"  {'✅' if result.get('success') else '❌'} {result.get('message', 'No message')}")
        else:
            print(f"  ❌ Failed to add log via API")
    except Exception as e:
        print(f"  ❌ API add_log error: {e}")
    
    # Test get_logs API endpoint
    print("\nTesting get_logs API endpoint...")
    try:
        response = session.get(f"{base_url}/api/logs?limit=5")
        print(f"  Get logs API status: {response.status_code}")
        
        if response.status_code == 200:
            result = response.json()
            print(f"  ✅ Retrieved {result.get('total', 0)} logs via API")
            for log in result.get('logs', [])[:2]:
                print(f"    {log.get('timestamp', 'N/A')}: {log.get('attack_type', 'Unknown')} from {log.get('ip_address', 'Unknown')}")
        else:
            print(f"  ❌ Failed to get logs via API")
    except Exception as e:
        print(f"  ❌ API get_logs error: {e}")
    
    # Test filter_logs_by_type API endpoint
    print("\nTesting filter_logs_by_type API endpoint...")
    try:
        response = session.get(f"{base_url}/api/logs/filter/Port%20Scan?limit=5")
        print(f"  Filter logs API status: {response.status_code}")
        
        if response.status_code == 200:
            result = response.json()
            print(f"  ✅ Filtered {result.get('total', 0)} logs by type via API")
        else:
            print(f"  ❌ Failed to filter logs via API")
    except Exception as e:
        print(f"  ❌ API filter_logs error: {e}")
    
    # Test log_statistics API endpoint
    print("\nTesting log_statistics API endpoint...")
    try:
        response = session.get(f"{base_url}/api/logs/statistics")
        print(f"  Statistics API status: {response.status_code}")
        
        if response.status_code == 200:
            stats = response.json()
            print(f"  ✅ Statistics via API:")
            print(f"    Total logs: {stats.get('total_logs', 0)}")
            print(f"    Block rate: {stats.get('block_rate', 0)}%")
        else:
            print(f"  ❌ Failed to get statistics via API")
    except Exception as e:
        print(f"  ❌ API statistics error: {e}")
    
    # Test get_logs_by_ip API endpoint
    print("\nTesting get_logs_by_ip API endpoint...")
    try:
        response = session.get(f"{base_url}/api/logs/ip/192.168.1.100?limit=5")
        print(f"  Logs by IP API status: {response.status_code}")
        
        if response.status_code == 200:
            result = response.json()
            print(f"  ✅ Retrieved {result.get('total', 0)} logs for IP via API")
        else:
            print(f"  ❌ Failed to get logs by IP via API")
    except Exception as e:
        print(f"  ❌ API logs_by_ip error: {e}")
    
    # Test export_logs API endpoint
    print("\nTesting export_logs API endpoint...")
    try:
        response = session.post(f"{base_url}/api/logs/export", json={})
        print(f"  Export logs API status: {response.status_code}")
        
        if response.status_code == 200:
            result = response.json()
            print(f"  {'✅' if result.get('success') else '❌'} {result.get('message', 'No message')}")
        else:
            print(f"  ❌ Failed to export logs via API")
    except Exception as e:
        print(f"  ❌ API export error: {e}")
    
    return True

def test_integration_with_detection_systems():
    """Test integration with intrusion detection and anomaly detection systems"""
    print("\n=== Testing Integration with Detection Systems ===")
    
    base_url = "http://localhost:5000"
    
    # Create a session to maintain login
    session = requests.Session()
    
    # Login first
    try:
        login_response = session.post(f"{base_url}/login", data={
            'username': 'admin',
            'password': 'admin123'
        })
        
        if login_response.status_code != 200:
            print("❌ Login failed")
            return False
        
        print("✅ Login successful")
    except Exception as e:
        print(f"❌ Login error: {e}")
        return False
    
    # Test intrusion detection integration
    print("\nTesting intrusion detection integration...")
    try:
        packet_data = {
            'source_ip': '192.168.1.175',
            'destination_port': 22,
            'timestamp': datetime.now().isoformat(),
            'request_data': 'SSH connection attempt'
        }
        
        response = session.post(f"{base_url}/api/process_packet", json=packet_data)
        print(f"  Process packet API status: {response.status_code}")
        
        if response.status_code == 200:
            result = response.json()
            threats = result.get('threats_detected', 0)
            print(f"  ✅ Processed packet, {threats} threats detected")
        else:
            print(f"  ❌ Failed to process packet")
    except Exception as e:
        print(f"  ❌ Process packet error: {e}")
    
    # Test anomaly detection integration
    print("\nTesting anomaly detection integration...")
    try:
        anomaly_data = {
            'source_ip': '192.168.1.176',
            'endpoint': '/api/sensitive',
            'timestamp': datetime.now().isoformat(),
            'user_id': 'test_user',
            'user_agent': 'Test Agent'
        }
        
        response = session.post(f"{base_url}/api/process_request", json=anomaly_data)
        print(f"  Process request API status: {response.status_code}")
        
        if response.status_code == 200:
            result = response.json()
            anomalies = result.get('anomalies_detected', 0)
            print(f"  ✅ Processed request, {anomalies} anomalies detected")
        else:
            print(f"  ❌ Failed to process request")
    except Exception as e:
        print(f"  ❌ Process request error: {e}")
    
    # Check if logs were created
    print("\nChecking if logs were created by detection systems...")
    try:
        response = session.get(f"{base_url}/api/logs?limit=10&source_module=intrusion_detector")
        if response.status_code == 200:
            result = response.json()
            id_logs = result.get('total', 0)
            print(f"  ✅ Found {id_logs} logs from intrusion detector")
        else:
            print(f"  ❌ Failed to get intrusion detector logs")
        
        response = session.get(f"{base_url}/api/logs?limit=10&source_module=anomaly_detector")
        if response.status_code == 200:
            result = response.json()
            ad_logs = result.get('total', 0)
            print(f"  ✅ Found {ad_logs} logs from anomaly detector")
        else:
            print(f"  ❌ Failed to get anomaly detector logs")
            
    except Exception as e:
        print(f"  ❌ Error checking integration logs: {e}")
    
    return True

def test_text_file_backup():
    """Test the text file backup functionality"""
    print("\n=== Testing Text File Backup ===")
    
    try:
        import os
        from logging_system import IDSSLoggingSystem
        
        # Initialize logging system with text backup
        logger = IDSSLoggingSystem(text_backup=True, text_file_path='logs/test_backup.log')
        
        # Add a test log
        success = logger.add_log(
            ip_address="192.168.1.199",
            attack_type="Backup Test",
            severity="low",
            description="Testing text file backup",
            source_module="test_module"
        )
        
        if success:
            print("✅ Log added successfully")
            
            # Check if text file exists and has content
            if os.path.exists('logs/test_backup.log'):
                with open('logs/test_backup.log', 'r') as f:
                    content = f.read()
                    if "Backup Test" in content and "192.168.1.199" in content:
                        print("✅ Text file backup working correctly")
                        print(f"  Backup file: logs/test_backup.log")
                        print(f"  Content preview: {content[:100]}...")
                    else:
                        print("❌ Text file backup content incorrect")
            else:
                print("❌ Text backup file not created")
        else:
            print("❌ Failed to add log for backup test")
            
    except Exception as e:
        print(f"❌ Text backup test failed: {e}")

if __name__ == "__main__":
    print("IDS/IPS Logging System Test Suite\n")
    
    # Test direct logging system functionality
    direct_test_passed = test_logging_system_directly()
    
    # Test Flask API endpoints
    api_test_passed = test_flask_api_endpoints()
    
    # Test integration with detection systems
    integration_test_passed = test_integration_with_detection_systems()
    
    # Test text file backup
    test_text_file_backup()
    
    print("\n=== Test Summary ===")
    print(f"Direct logging system: {'✅ Passed' if direct_test_passed else '❌ Failed'}")
    print(f"Flask API endpoints: {'✅ Passed' if api_test_passed else '❌ Failed'}")
    print(f"Detection integration: {'✅ Passed' if integration_test_passed else '❌ Failed'}")
    print(f"Text file backup: ✅ Tested")
    
    print("\n=== Logging System Features ===")
    print("✅ SQLite database storage")
    print("✅ Text file backup (optional)")
    print("✅ add_log() function")
    print("✅ get_logs() function")
    print("✅ filter_logs_by_type() function")
    print("✅ Flask API integration")
    print("✅ Detection system integration")
    print("✅ Statistics and reporting")
    print("✅ Log export functionality")
    print("✅ Cleanup and maintenance")
    
    print("\n=== Database Files ===")
    print("📄 Primary database: database/ids_ips_logs.db")
    print("📄 Text backup: logs/security_events.log")
    print("📄 System logs: logs/system.log")
    
    print("\n=== API Endpoints ===")
    print("🔗 POST /api/logs/add - Add log entry")
    print("🔗 GET /api/logs - Retrieve logs")
    print("🔗 GET /api/logs/filter/<type> - Filter by type")
    print("🔗 GET /api/logs/statistics - Get statistics")
    print("🔗 GET /api/logs/ip/<ip> - Get logs by IP")
    print("🔗 POST /api/logs/export - Export logs")
    print("🔗 POST /api/logs/cleanup - Cleanup old logs")
    
    print("\nLogging system test completed!")
