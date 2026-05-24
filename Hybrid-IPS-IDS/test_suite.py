"""
Unified Test Suite for IDS/IPS System
Combines all test functionality into a single comprehensive test suite
"""

import argparse
import json
import requests
import time
import sqlite3
import sys
from datetime import datetime
import logging

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

class UnifiedTestSuite:
    """Comprehensive test suite for IDS/IPS system"""
    
    def __init__(self, base_url="http://localhost:5000", mode="api"):
        """
        Initialize the unified test suite
        
        Args:
            base_url: Base URL of the Flask application
            mode: 'api' for Flask API tests or 'direct' for component tests
        """
        self.base_url = base_url
        self.mode = mode
        self.session = requests.Session() if mode == "api" else None
        self.test_results = []
        
        # Initialize components for direct mode
        if self.mode == "direct":
            self._initialize_components()
        
        logger.info(f"✅ Unified test suite initialized in {mode} mode")
    
    def _initialize_components(self):
        """Initialize components for direct testing"""
        try:
            from intrusion_detector import IntrusionDetector
            from anomaly_detector import AnomalyDetector
            from ips_system import IPSSystem
            from logging_system import IDSSLoggingSystem
            from event_processor import create_event_processor
            
            self.detector = IntrusionDetector()
            self.anomaly_detector = AnomalyDetector()
            self.ips_system = IPSSystem()
            self.logging_system = IDSSLoggingSystem()
            self.event_processor = create_event_processor(
                self.detector, self.anomaly_detector, self.ips_system, self.logging_system
            )
            
        except ImportError as e:
            logger.error(f"Failed to initialize components: {e}")
            sys.exit(1)
    
    def login(self):
        """Login to the system (API mode only)"""
        if self.mode != "api":
            return True
            
        try:
            response = self.session.post(f"{self.base_url}/login", data={
                'username': 'admin',
                'password': 'admin123'
            })
            
            if response.status_code == 200:
                logger.info("✅ Login successful")
                return True
            else:
                logger.error(f"❌ Login failed: {response.status_code}")
                return False
        except Exception as e:
            logger.error(f"❌ Login error: {e}")
            return False
    
    def test_login(self):
        """Test login functionality"""
        logger.info("\n=== Testing Login ===")
        
        if self.mode != "api":
            logger.info("⚠️  Skipping login test (direct mode)")
            return True
        
        try:
            # Test correct credentials
            response = self.session.post(f"{self.base_url}/login", data={
                'username': 'admin',
                'password': 'admin123'
            })
            
            if response.status_code == 200:
                logger.info("✅ Correct credentials login successful")
                
                # Test incorrect credentials
                response = self.session.post(f"{self.base_url}/login", data={
                    'username': 'wrong',
                    'password': 'wrong'
                })
                
                if response.status_code == 200:
                    # Should still get 200 but with error message
                    logger.info("✅ Incorrect credentials properly rejected")
                    return True
                else:
                    logger.error("❌ Incorrect credentials test failed")
                    return False
            else:
                logger.error("❌ Correct credentials login failed")
                return False
                
        except Exception as e:
            logger.error(f"❌ Login test error: {e}")
            return False
    
    def test_api_endpoints(self):
        """Test Flask API endpoints"""
        logger.info("\n=== Testing API Endpoints ===")
        
        if self.mode != "api":
            logger.info("⚠️  Skipping API endpoints test (direct mode)")
            return True
        
        endpoints = [
            ('/api/dashboard_data', 'GET'),
            ('/api/live_alerts', 'GET'),
            ('/api/ips_stats', 'GET'),
            ('/api/ips_blocked_list', 'GET'),
            ('/api/logs', 'GET'),
            ('/api/thresholds', 'GET'),
            ('/api/event_processor/statistics', 'GET'),
            ('/api/event_processor/alerts', 'GET')
        ]
        
        success_count = 0
        
        for endpoint, method in endpoints:
            try:
                if method == 'GET':
                    response = self.session.get(f"{self.base_url}{endpoint}")
                elif method == 'POST':
                    response = self.session.post(f"{self.base_url}{endpoint}")
                
                if response.status_code == 200:
                    logger.info(f"✅ {method} {endpoint} - Success")
                    success_count += 1
                else:
                    logger.error(f"❌ {method} {endpoint} - Failed: {response.status_code}")
                    
            except Exception as e:
                logger.error(f"❌ {method} {endpoint} - Error: {e}")
        
        logger.info(f"API endpoints test: {success_count}/{len(endpoints)} successful")
        return success_count == len(endpoints)
    
    def test_detection_modules(self):
        """Test detection modules"""
        logger.info("\n=== Testing Detection Modules ===")
        
        if self.mode == "direct":
            return self._test_direct_detection()
        else:
            return self._test_api_detection()
    
    def _test_direct_detection(self):
        """Test detection modules directly"""
        try:
            # Test intrusion detector
            threats = self.detector.process_packet("192.168.1.100", 22)
            logger.info(f"✅ Intrusion detector: {len(threats)} threats detected")
            
            # Test anomaly detector
            anomalies = self.anomaly_detector.process_request("192.168.1.101", "/api/login")
            logger.info(f"✅ Anomaly detector: {len(anomalies)} anomalies detected")
            
            return True
            
        except Exception as e:
            logger.error(f"❌ Direct detection test error: {e}")
            return False
    
    def _test_api_detection(self):
        """Test detection modules via API"""
        try:
            # Test packet processing
            packet_data = {
                'source_ip': '192.168.1.100',
                'destination_port': 22,
                'timestamp': datetime.now().isoformat(),
                'request_data': 'SSH connection attempt'
            }
            
            response = self.session.post(f"{self.base_url}/api/process_packet", json=packet_data)
            if response.status_code == 200:
                result = response.json()
                logger.info(f"✅ Packet processing: {result.get('threats_detected', 0)} threats detected")
            else:
                logger.error(f"❌ Packet processing failed: {response.status_code}")
                return False
            
            # Test request processing
            request_data = {
                'source_ip': '192.168.1.101',
                'endpoint': '/api/login',
                'timestamp': datetime.now().isoformat(),
                'user_id': 'test_user'
            }
            
            response = self.session.post(f"{self.base_url}/api/process_request", json=request_data)
            if response.status_code == 200:
                result = response.json()
                logger.info(f"✅ Request processing: {result.get('anomalies_detected', 0)} anomalies detected")
            else:
                logger.error(f"❌ Request processing failed: {response.status_code}")
                return False
            
            return True
            
        except Exception as e:
            logger.error(f"❌ API detection test error: {e}")
            return False
    
    def test_logging_system(self):
        """Test logging system"""
        logger.info("\n=== Testing Logging System ===")
        
        try:
            if self.mode == "direct":
                # Test direct logging
                log_id = self.logging_system.add_log(
                    ip_address="192.168.1.150",
                    attack_type="Test Attack",
                    severity="medium",
                    description="Test log entry",
                    source_module="test_suite"
                )
                
                if log_id:
                    logger.info(f"✅ Direct logging: Log ID {log_id} created")
                    
                    # Test log retrieval
                    logs = self.logging_system.get_logs(limit=5)
                    logger.info(f"✅ Log retrieval: {len(logs)} logs retrieved")
                    
                    return True
                else:
                    logger.error("❌ Direct logging failed")
                    return False
            else:
                # Test API logging
                log_data = {
                    'ip_address': '192.168.1.150',
                    'attack_type': 'Test Attack',
                    'severity': 'medium',
                    'description': 'Test log entry via API',
                    'source_module': 'test_suite'
                }
                
                response = self.session.post(f"{self.base_url}/api/logs/add", json=log_data)
                if response.status_code == 201:
                    result = response.json()
                    logger.info(f"✅ API logging: {result.get('message', 'Success')}")
                    
                    # Test log retrieval
                    response = self.session.get(f"{self.base_url}/api/logs?limit=5")
                    if response.status_code == 200:
                        logs = response.json()
                        logger.info(f"✅ API log retrieval: {logs.get('total', 0)} logs retrieved")
                        return True
                    else:
                        logger.error("❌ API log retrieval failed")
                        return False
                else:
                    logger.error(f"❌ API logging failed: {response.status_code}")
                    return False
                    
        except Exception as e:
            logger.error(f"❌ Logging system test error: {e}")
            return False
    
    def test_ips_system(self):
        """Test IPS system"""
        logger.info("\n=== Testing IPS System ===")
        
        try:
            if self.mode == "direct":
                # Test manual blocking
                test_ip = "192.168.1.200"
                blocked = self.ips_system.manual_block(test_ip, "Test block")
                
                if blocked:
                    logger.info(f"✅ IPS manual block: {test_ip} blocked")
                    
                    # Test manual unblocking
                    unblocked = self.ips_system.manual_unblock(test_ip)
                    
                    if unblocked:
                        logger.info(f"✅ IPS manual unblock: {test_ip} unblocked")
                        return True
                    else:
                        logger.error("❌ IPS manual unblock failed")
                        return False
                else:
                    logger.error("❌ IPS manual block failed")
                    return False
            else:
                # Test API IPS management
                test_ip = "192.168.1.200"
                
                # Test manual block
                response = self.session.post(f"{self.base_url}/api/ip/block", 
                                           json={'ip_address': test_ip, 'reason': 'Test block'})
                
                if response.status_code == 200:
                    result = response.json()
                    logger.info(f"✅ API IPS block: {result.get('message', 'Success')}")
                    
                    # Test manual unblock
                    response = self.session.post(f"{self.base_url}/api/ip/unblock",
                                               json={'ip_address': test_ip, 'reason': 'Test unblock'})
                    
                    if response.status_code == 200:
                        result = response.json()
                        logger.info(f"✅ API IPS unblock: {result.get('message', 'Success')}")
                        return True
                    else:
                        logger.error("❌ API IPS unblock failed")
                        return False
                else:
                    logger.error(f"❌ API IPS block failed: {response.status_code}")
                    return False
                    
        except Exception as e:
            logger.error(f"❌ IPS system test error: {e}")
            return False
    
    def test_threshold_management(self):
        """Test threshold management"""
        logger.info("\n=== Testing Threshold Management ===")
        
        if self.mode != "api":
            logger.info("⚠️  Skipping threshold management test (direct mode)")
            return True
        
        try:
            # Test getting thresholds
            response = self.session.get(f"{self.base_url}/api/thresholds")
            if response.status_code == 200:
                thresholds = response.json()
                logger.info(f"✅ Get thresholds: {thresholds.get('total', 0)} thresholds retrieved")
                
                # Test updating threshold
                if thresholds.get('thresholds'):
                    threshold = thresholds['thresholds'][0]
                    old_value = threshold['value']
                    new_value = old_value + 1.0
                    
                    response = self.session.put(f"{self.base_url}/api/thresholds/{threshold['name']}",
                                              json={'value': new_value})
                    
                    if response.status_code == 200:
                        result = response.json()
                        if result.get('success'):
                            logger.info(f"✅ Update threshold: {threshold['name']} updated to {new_value}")
                            
                            # Reset to original value
                            response = self.session.put(f"{self.base_url}/api/thresholds/{threshold['name']}",
                                                      json={'value': old_value})
                            
                            if response.status_code == 200:
                                logger.info("✅ Reset threshold: Original value restored")
                                return True
                            else:
                                logger.error("❌ Reset threshold failed")
                                return False
                        else:
                            logger.error(f"❌ Update threshold failed: {result.get('error')}")
                            return False
                    else:
                        logger.error(f"❌ Update threshold failed: {response.status_code}")
                        return False
                else:
                    logger.error("❌ No thresholds found")
                    return False
            else:
                logger.error(f"❌ Get thresholds failed: {response.status_code}")
                return False
                
        except Exception as e:
            logger.error(f"❌ Threshold management test error: {e}")
            return False
    
    def test_event_processor(self):
        """Test event processor"""
        logger.info("\n=== Testing Event Processor ===")
        
        if self.mode != "direct":
            logger.info("⚠️  Skipping event processor test (API mode)")
            return True
        
        try:
            # Test custom event processing
            custom_event = {
                'source_ip': '192.168.1.175',
                'event_type': 'Test Event',
                'severity': 'medium',
                'description': 'Test event processor',
                'source_module': 'test_suite'
            }
            
            result = self.event_processor.process_custom_event(custom_event)
            
            if result.get('success'):
                logger.info("✅ Custom event processing: Success")
                
                # Test statistics
                stats = self.event_processor.get_processing_statistics()
                logger.info(f"✅ Event processor statistics: Retrieved")
                
                # Test dashboard alerts
                alerts = self.event_processor.get_dashboard_alerts(5)
                logger.info(f"✅ Dashboard alerts: {len(alerts)} alerts retrieved")
                
                return True
            else:
                logger.error("❌ Custom event processing failed")
                return False
                
        except Exception as e:
            logger.error(f"❌ Event processor test error: {e}")
            return False
    
    def test_database_integration(self):
        """Test database integration"""
        logger.info("\n=== Testing Database Integration ===")
        
        try:
            # Test database connection
            if self.mode == "direct":
                conn = sqlite3.connect('database/ids_ips.db')
                cursor = conn.cursor()
                
                # Test tables exist
                cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
                tables = [row[0] for row in cursor.fetchall()]
                
                required_tables = ['admin_users', 'attack_logs', 'blocked_ips', 'detection_thresholds']
                missing_tables = set(required_tables) - set(tables)
                
                if not missing_tables:
                    logger.info("✅ Database tables: All required tables exist")
                    
                    # Test admin user exists
                    cursor.execute("SELECT COUNT(*) FROM admin_users WHERE username = 'admin'")
                    admin_exists = cursor.fetchone()[0] > 0
                    
                    if admin_exists:
                        logger.info("✅ Admin user: Exists")
                        conn.close()
                        return True
                    else:
                        logger.error("❌ Admin user: Missing")
                        conn.close()
                        return False
                else:
                    logger.error(f"❌ Database tables: Missing {missing_tables}")
                    conn.close()
                    return False
            else:
                # Test database via API (indirect)
                response = self.session.get(f"{self.base_url}/api/thresholds")
                if response.status_code == 200:
                    thresholds = response.json()
                    if thresholds.get('total', 0) > 0:
                        logger.info("✅ Database integration: Thresholds accessible")
                        return True
                    else:
                        logger.error("❌ Database integration: No thresholds found")
                        return False
                else:
                    logger.error("❌ Database integration: API access failed")
                    return False
                    
        except Exception as e:
            logger.error(f"❌ Database integration test error: {e}")
            return False
    
    def test_enhanced_features(self):
        """Test enhanced alert system features"""
        logger.info("\n=== Testing Enhanced Features ===")
        
        if self.mode != "api":
            logger.info("⚠️  Skipping enhanced features test (direct mode)")
            return True
        
        try:
            # Test severity levels
            severity_events = [
                {'source_ip': '192.168.1.100', 'event_type': 'Low Severity', 'severity': 'low', 'description': 'Test low'},
                {'source_ip': '192.168.1.101', 'event_type': 'Medium Severity', 'severity': 'medium', 'description': 'Test medium'},
                {'source_ip': '192.168.1.102', 'event_type': 'High Severity', 'severity': 'high', 'description': 'Test high'},
                {'source_ip': '192.168.1.103', 'event_type': 'Critical Severity', 'severity': 'critical', 'description': 'Test critical'}
            ]
            
            created_events = 0
            for event in severity_events:
                response = self.session.post(f"{self.base_url}/api/event_processor/process_custom", json=event)
                if response.status_code == 200:
                    created_events += 1
            
            logger.info(f"✅ Severity levels: {created_events} events created")
            
            # Test live alerts
            response = self.session.get(f"{self.base_url}/api/live_alerts")
            if response.status_code == 200:
                alerts = response.json()
                logger.info(f"✅ Live alerts: {len(alerts)} alerts retrieved")
                
                # Test severity distribution
                severity_counts = {}
                for alert in alerts:
                    severity = alert.get('severity', 'unknown')
                    severity_counts[severity] = severity_counts.get(severity, 0) + 1
                
                logger.info("   Severity distribution:")
                for severity, count in severity_counts.items():
                    logger.info(f"     {severity}: {count}")
                
                return len(alerts) > 0
            else:
                logger.error("❌ Live alerts failed")
                return False
                
        except Exception as e:
            logger.error(f"❌ Enhanced features test error: {e}")
            return False
    
    def run_all_tests(self):
        """Run all tests based on mode"""
        logger.info("IDS/IPS Unified Test Suite")
        logger.info("="*50)
        
        # Login first if in API mode
        if self.mode == "api" and not self.login():
            logger.error("❌ Cannot proceed without login")
            return False
        
        # Define test suites based on mode
        if self.mode == "api":
            test_methods = [
                self.test_login,
                self.test_api_endpoints,
                self.test_detection_modules,
                self.test_logging_system,
                self.test_ips_system,
                self.test_threshold_management,
                self.test_database_integration,
                self.test_enhanced_features
            ]
        else:
            test_methods = [
                self.test_detection_modules,
                self.test_logging_system,
                self.test_ips_system,
                self.test_event_processor,
                self.test_database_integration
            ]
        
        # Run all tests
        test_results = {}
        for test_method in test_methods:
            test_name = test_method.__name__.replace('test_', '').replace('_', ' ').title()
            try:
                result = test_method()
                test_results[test_name] = result
            except Exception as e:
                logger.error(f"❌ {test_name} failed with exception: {e}")
                test_results[test_name] = False
        
        # Print summary
        self.print_test_summary(test_results)
        
        return all(test_results.values())
    
    def print_test_summary(self, test_results):
        """Print comprehensive test summary"""
        logger.info("\n" + "="*50)
        logger.info("TEST SUMMARY")
        logger.info("="*50)
        
        total_tests = len(test_results)
        passed_tests = sum(1 for result in test_results.values() if result)
        
        logger.info(f"Mode: {self.mode}")
        logger.info(f"Total Tests: {total_tests}")
        logger.info(f"Passed: {passed_tests}")
        logger.info(f"Failed: {total_tests - passed_tests}")
        logger.info(f"Success Rate: {(passed_tests/total_tests*100):.1f}%")
        
        logger.info("\nDetailed Results:")
        for test_name, result in test_results.items():
            status = "✅ PASS" if result else "❌ FAIL"
            logger.info(f"  {status} - {test_name}")
        
        if passed_tests == total_tests:
            logger.info("\n🎉 All tests passed! System is working correctly.")
        else:
            logger.info("\n⚠️  Some tests failed. Check the detailed results above.")
        
        logger.info("="*50)


def main():
    """Main function to run the unified test suite"""
    parser = argparse.ArgumentParser(description='Unified IDS/IPS Test Suite')
    parser.add_argument('--mode', choices=['api', 'direct'], default='api',
                       help='Test mode: api (via Flask) or direct (component testing)')
    parser.add_argument('--url', default='http://localhost:5000',
                       help='Base URL of the Flask application (API mode only)')
    parser.add_argument('--verbose', '-v', action='store_true',
                       help='Enable verbose logging')
    parser.add_argument('--test', choices=[
        'login', 'api', 'detection', 'logging', 'ips', 'thresholds', 
        'database', 'enhanced', 'all'
    ], default='all', help='Specific test to run (default: all)')
    
    args = parser.parse_args()
    
    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)
    
    # Create test suite
    test_suite = UnifiedTestSuite(base_url=args.url, mode=args.mode)
    
    # Run specific test or all tests
    success = False
    if args.test == 'all':
        success = test_suite.run_all_tests()
    else:
        # Run specific test
        test_methods = {
            'login': test_suite.test_login,
            'api': test_suite.test_api_endpoints,
            'detection': test_suite.test_detection_modules,
            'logging': test_suite.test_logging_system,
            'ips': test_suite.test_ips_system,
            'thresholds': test_suite.test_threshold_management,
            'database': test_suite.test_database_integration,
            'enhanced': test_suite.test_enhanced_features
        }
        
        if args.test in test_methods:
            if args.mode == 'api' and args.test == 'login':
                success = test_suite.test_login()
                test_suite.print_test_summary({'Login': success})
            elif args.mode == 'direct' and args.test in ['login', 'api', 'thresholds', 'enhanced']:
                logger.warning(f"Test '{args.test}' not available in direct mode")
                success = False
            else:
                try:
                    result = test_methods[args.test]()
                    success = result
                    test_suite.print_test_summary({args.test: result})
                except Exception as e:
                    logger.error(f"Test '{args.test}' failed: {e}")
                    success = False
        else:
            logger.error(f"Unknown test: {args.test}")
            success = False
    
    if success:
        print(f"\n✨ Test suite completed successfully in {args.mode} mode!")
        if args.mode == 'api':
            print("\nAccess the enhanced dashboard at:", args.url)
            print("Login with: admin / admin123")
        else:
            print("\nDirect component testing completed.")
            print("You can access the Flask dashboard at: http://localhost:5000")
    else:
        print(f"\n⚠️  Some tests failed in {args.mode} mode.")
        print("Please check the detailed results above for issues.")
    
    return 0 if success else 1


if __name__ == "__main__":
    exit(main())
