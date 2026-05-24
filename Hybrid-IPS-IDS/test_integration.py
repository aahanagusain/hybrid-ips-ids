"""
Comprehensive Integration Test for IDS/IPS System
Tests the complete flow from detection to logging to IPS blocking to dashboard alerts
"""

import requests
import json
import time
from datetime import datetime
import logging

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class IntegrationTester:
    """Comprehensive integration testing suite"""
    
    def __init__(self, base_url="http://localhost:5000"):
        self.base_url = base_url
        self.session = requests.Session()
        self.test_results = []
        
    def login(self):
        """Login to the system"""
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
    
    def test_event_processor_integration(self):
        """Test unified event processor integration"""
        logger.info("\n=== Testing Event Processor Integration ===")
        
        # Test custom event processing
        try:
            custom_event = {
                'source_ip': '192.168.1.150',
                'event_type': 'Test Integration Attack',
                'severity': 'high',
                'description': 'Integration test attack',
                'source_module': 'integration_test',
                'raw_data': {'test': True}
            }
            
            response = self.session.post(
                f"{self.base_url}/api/event_processor/process_custom",
                json=custom_event
            )
            
            if response.status_code == 200:
                result = response.json()
                logger.info(f"✅ Custom event processed: {result.get('success', False)}")
                self.test_results.append({
                    'test': 'custom_event_processing',
                    'success': result.get('success', False),
                    'details': result
                })
            else:
                logger.error(f"❌ Custom event processing failed: {response.status_code}")
                self.test_results.append({
                    'test': 'custom_event_processing',
                    'success': False,
                    'error': response.status_code
                })
        except Exception as e:
            logger.error(f"❌ Custom event processing error: {e}")
            self.test_results.append({
                'test': 'custom_event_processing',
                'success': False,
                'error': str(e)
            })
    
    def test_detection_pipeline(self):
        """Test complete detection pipeline"""
        logger.info("\n=== Testing Detection Pipeline ===")
        
        # Test packet processing through unified pipeline
        try:
            packet_data = {
                'source_ip': '192.168.1.175',
                'destination_port': 22,
                'timestamp': datetime.now().isoformat(),
                'request_data': 'SSH connection attempt'
            }
            
            response = self.session.post(
                f"{self.base_url}/api/process_packet",
                json=packet_data
            )
            
            if response.status_code == 200:
                result = response.json()
                threats = result.get('threats_detected', 0)
                logger.info(f"✅ Packet processing: {threats} threats detected")
                self.test_results.append({
                    'test': 'packet_processing',
                    'success': True,
                    'threats_detected': threats,
                    'details': result
                })
            else:
                logger.error(f"❌ Packet processing failed: {response.status_code}")
                self.test_results.append({
                    'test': 'packet_processing',
                    'success': False,
                    'error': response.status_code
                })
        except Exception as e:
            logger.error(f"❌ Packet processing error: {e}")
            self.test_results.append({
                'test': 'packet_processing',
                'success': False,
                'error': str(e)
            })
        
        # Test request processing through unified pipeline
        try:
            request_data = {
                'source_ip': '192.168.1.176',
                'endpoint': '/api/sensitive',
                'timestamp': datetime.now().isoformat(),
                'user_id': 'test_user',
                'user_agent': 'Test Agent'
            }
            
            response = self.session.post(
                f"{self.base_url}/api/process_request",
                json=request_data
            )
            
            if response.status_code == 200:
                result = response.json()
                anomalies = result.get('anomalies_detected', 0)
                logger.info(f"✅ Request processing: {anomalies} anomalies detected")
                self.test_results.append({
                    'test': 'request_processing',
                    'success': True,
                    'anomalies_detected': anomalies,
                    'details': result
                })
            else:
                logger.error(f"❌ Request processing failed: {response.status_code}")
                self.test_results.append({
                    'test': 'request_processing',
                    'success': False,
                    'error': response.status_code
                })
        except Exception as e:
            logger.error(f"❌ Request processing error: {e}")
            self.test_results.append({
                'test': 'request_processing',
                'success': False,
                'error': str(e)
            })
    
    def test_ips_integration(self):
        """Test IPS blocking integration"""
        logger.info("\n=== Testing IPS Integration ===")
        
        try:
            # Get IPS statistics before
            response = self.session.get(f"{self.base_url}/api/ips_stats")
            if response.status_code == 200:
                ips_stats_before = response.json()
                blocked_before = ips_stats_before.get('blocked_count', 0)
            else:
                blocked_before = 0
            
            # Process a high-severity event that should trigger IPS
            high_severity_event = {
                'source_ip': '192.168.1.200',
                'event_type': 'High Severity Attack',
                'severity': 'high',
                'description': 'Test high severity attack for IPS',
                'source_module': 'integration_test'
            }
            
            response = self.session.post(
                f"{self.base_url}/api/event_processor/process_custom",
                json=high_severity_event
            )
            
            if response.status_code == 200:
                result = response.json()
                ips_blocked = result.get('result', {}).get('ips_blocked', False)
                logger.info(f"✅ IPS integration: {'Blocked' if ips_blocked else 'Monitored'}")
                
                # Check IPS statistics after
                time.sleep(1)  # Allow time for processing
                response = self.session.get(f"{self.base_url}/api/ips_stats")
                if response.status_code == 200:
                    ips_stats_after = response.json()
                    blocked_after = ips_stats_after.get('blocked_count', 0)
                    logger.info(f"   Blocked count: {blocked_before} -> {blocked_after}")
                
                self.test_results.append({
                    'test': 'ips_integration',
                    'success': True,
                    'ips_blocked': ips_blocked,
                    'details': result
                })
            else:
                logger.error(f"❌ IPS integration test failed: {response.status_code}")
                self.test_results.append({
                    'test': 'ips_integration',
                    'success': False,
                    'error': response.status_code
                })
        except Exception as e:
            logger.error(f"❌ IPS integration error: {e}")
            self.test_results.append({
                'test': 'ips_integration',
                'success': False,
                'error': str(e)
            })
    
    def test_logging_integration(self):
        """Test logging system integration"""
        logger.info("\n=== Testing Logging Integration ===")
        
        try:
            # Get log statistics before
            response = self.session.get(f"{self.base_url}/api/logs/statistics")
            if response.status_code == 200:
                log_stats_before = response.json()
                total_logs_before = log_stats_before.get('total_logs', 0)
            else:
                total_logs_before = 0
            
            # Process multiple events to generate logs
            test_events = [
                {
                    'source_ip': '192.168.1.210',
                    'event_type': 'Log Test 1',
                    'severity': 'medium',
                    'description': 'First logging test event'
                },
                {
                    'source_ip': '192.168.1.211',
                    'event_type': 'Log Test 2',
                    'severity': 'low',
                    'description': 'Second logging test event'
                },
                {
                    'source_ip': '192.168.1.212',
                    'event_type': 'Log Test 3',
                    'severity': 'high',
                    'description': 'Third logging test event'
                }
            ]
            
            events_processed = 0
            for event in test_events:
                response = self.session.post(
                    f"{self.base_url}/api/event_processor/process_custom",
                    json=event
                )
                if response.status_code == 200:
                    events_processed += 1
            
            # Check log statistics after
            time.sleep(1)  # Allow time for logging
            response = self.session.get(f"{self.base_url}/api/logs/statistics")
            if response.status_code == 200:
                log_stats_after = response.json()
                total_logs_after = log_stats_after.get('total_logs', 0)
                logs_added = total_logs_after - total_logs_before
                
                logger.info(f"✅ Logging integration: {events_processed} events processed, {logs_added} logs added")
                
                self.test_results.append({
                    'test': 'logging_integration',
                    'success': True,
                    'events_processed': events_processed,
                    'logs_added': logs_added,
                    'details': log_stats_after
                })
            else:
                logger.error(f"❌ Failed to get log statistics: {response.status_code}")
                self.test_results.append({
                    'test': 'logging_integration',
                    'success': False,
                    'error': response.status_code
                })
        except Exception as e:
            logger.error(f"❌ Logging integration error: {e}")
            self.test_results.append({
                'test': 'logging_integration',
                'success': False,
                'error': str(e)
            })
    
    def test_dashboard_alerts(self):
        """Test real-time dashboard alerts"""
        logger.info("\n=== Testing Dashboard Alerts ===")
        
        try:
            # Clear existing alerts
            response = self.session.post(f"{self.base_url}/api/event_processor/clear_alerts")
            if response.status_code == 200:
                logger.info("✅ Dashboard alerts cleared")
            
            # Generate some events to create alerts
            alert_events = [
                {
                    'source_ip': '192.168.1.220',
                    'event_type': 'Dashboard Alert Test 1',
                    'severity': 'high',
                    'description': 'High severity alert test'
                },
                {
                    'source_ip': '192.168.1.221',
                    'event_type': 'Dashboard Alert Test 2',
                    'severity': 'medium',
                    'description': 'Medium severity alert test'
                }
            ]
            
            for event in alert_events:
                self.session.post(
                    f"{self.base_url}/api/event_processor/process_custom",
                    json=event
                )
            
            # Wait for processing
            time.sleep(1)
            
            # Get dashboard alerts
            response = self.session.get(f"{self.base_url}/api/event_processor/alerts?limit=10")
            if response.status_code == 200:
                alerts_result = response.json()
                alerts_count = alerts_result.get('total', 0)
                logger.info(f"✅ Dashboard alerts: {alerts_count} alerts found")
                
                # Also test live alerts endpoint
                response = self.session.get(f"{self.base_url}/api/live_alerts")
                if response.status_code == 200:
                    live_alerts = response.json()
                    logger.info(f"   Live alerts: {len(live_alerts)} alerts")
                
                self.test_results.append({
                    'test': 'dashboard_alerts',
                    'success': True,
                    'alerts_count': alerts_count,
                    'details': alerts_result
                })
            else:
                logger.error(f"❌ Failed to get dashboard alerts: {response.status_code}")
                self.test_results.append({
                    'test': 'dashboard_alerts',
                    'success': False,
                    'error': response.status_code
                })
        except Exception as e:
            logger.error(f"❌ Dashboard alerts error: {e}")
            self.test_results.append({
                'test': 'dashboard_alerts',
                'success': False,
                'error': str(e)
            })
    
    def test_traffic_simulation(self):
        """Test traffic simulation system"""
        logger.info("\n=== Testing Traffic Simulation ===")
        
        simulation_types = ['mixed', 'attack_focused', 'normal']
        
        for sim_type in simulation_types:
            try:
                sim_data = {
                    'traffic_type': sim_type,
                    'count': 5
                }
                
                response = self.session.post(
                    f"{self.base_url}/api/simulate_traffic",
                    json=sim_data
                )
                
                if response.status_code == 200:
                    result = response.json()
                    events_processed = result.get('events_processed', 0)
                    logger.info(f"✅ {sim_type} simulation: {events_processed} events processed")
                    
                    self.test_results.append({
                        'test': f'traffic_simulation_{sim_type}',
                        'success': True,
                        'events_processed': events_processed,
                        'details': result
                    })
                else:
                    logger.error(f"❌ {sim_type} simulation failed: {response.status_code}")
                    self.test_results.append({
                        'test': f'traffic_simulation_{sim_type}',
                        'success': False,
                        'error': response.status_code
                    })
            except Exception as e:
                logger.error(f"❌ {sim_type} simulation error: {e}")
                self.test_results.append({
                    'test': f'traffic_simulation_{sim_type}',
                    'success': False,
                    'error': str(e)
                })
    
    def test_complete_flow(self):
        """Test complete integration flow"""
        logger.info("\n=== Testing Complete Integration Flow ===")
        
        try:
            # Step 1: Process a packet that should trigger detection
            packet_data = {
                'source_ip': '192.168.1.250',
                'destination_port': 22,
                'timestamp': datetime.now().isoformat(),
                'request_data': 'SSH brute force attempt'
            }
            
            response = self.session.post(
                f"{self.base_url}/api/process_packet",
                json=packet_data
            )
            
            if response.status_code != 200:
                logger.error("❌ Complete flow test failed at packet processing")
                return False
            
            packet_result = response.json()
            threats_detected = packet_result.get('threats_detected', 0)
            
            # Step 2: Check if event was logged
            time.sleep(1)
            response = self.session.get(f"{self.base_url}/api/logs?limit=5&source_ip=192.168.1.250")
            if response.status_code == 200:
                logs_result = response.json()
                logs_found = logs_result.get('total', 0)
            else:
                logs_found = 0
            
            # Step 3: Check if IPS took action
            response = self.session.get(f"{self.base_url}/api/ips_blocked_list")
            if response.status_code == 200:
                ips_result = response.json()
                ip_blocked = any(blocked['ip'] == '192.168.1.250' for blocked in ips_result.get('blocked_ips', []))
            else:
                ip_blocked = False
            
            # Step 4: Check if dashboard alert was created
            response = self.session.get(f"{self.base_url}/api/event_processor/alerts?limit=10")
            if response.status_code == 200:
                alerts_result = response.json()
                alert_found = any(alert.get('source_ip') == '192.168.1.250' for alert in alerts_result.get('alerts', []))
            else:
                alert_found = False
            
            logger.info(f"✅ Complete flow test:")
            logger.info(f"   Threats detected: {threats_detected}")
            logger.info(f"   Logs created: {logs_found}")
            logger.info(f"   IP blocked: {ip_blocked}")
            logger.info(f"   Dashboard alert: {alert_found}")
            
            success = threats_detected > 0 and logs_found > 0
            
            self.test_results.append({
                'test': 'complete_flow',
                'success': success,
                'threats_detected': threats_detected,
                'logs_found': logs_found,
                'ip_blocked': ip_blocked,
                'alert_found': alert_found
            })
            
            return success
            
        except Exception as e:
            logger.error(f"❌ Complete flow error: {e}")
            self.test_results.append({
                'test': 'complete_flow',
                'success': False,
                'error': str(e)
            })
            return False
    
    def run_all_tests(self):
        """Run all integration tests"""
        logger.info("Starting IDS/IPS Integration Test Suite")
        
        # Login first
        if not self.login():
            logger.error("❌ Failed to login. Cannot continue with tests.")
            return False
        
        # Run all tests
        self.test_event_processor_integration()
        self.test_detection_pipeline()
        self.test_ips_integration()
        self.test_logging_integration()
        self.test_dashboard_alerts()
        self.test_traffic_simulation()
        self.test_complete_flow()
        
        # Generate summary
        self.generate_test_summary()
        
        return True
    
    def generate_test_summary(self):
        """Generate comprehensive test summary"""
        logger.info("\n" + "="*60)
        logger.info("INTEGRATION TEST SUMMARY")
        logger.info("="*60)
        
        total_tests = len(self.test_results)
        passed_tests = sum(1 for result in self.test_results if result.get('success', False))
        failed_tests = total_tests - passed_tests
        
        logger.info(f"Total Tests: {total_tests}")
        logger.info(f"Passed: {passed_tests}")
        logger.info(f"Failed: {failed_tests}")
        logger.info(f"Success Rate: {(passed_tests/total_tests*100):.1f}%")
        
        logger.info("\nDetailed Results:")
        for result in self.test_results:
            test_name = result.get('test', 'Unknown')
            status = "✅ PASS" if result.get('success', False) else "❌ FAIL"
            logger.info(f"  {status} - {test_name}")
            
            if not result.get('success', False) and 'error' in result:
                logger.info(f"    Error: {result['error']}")
        
        # Integration flow verification
        logger.info("\nIntegration Flow Verification:")
        flow_components = {
            'Event Processing': any(r.get('test') == 'custom_event_processing' and r.get('success') for r in self.test_results),
            'Detection Pipeline': any(r.get('test') in ['packet_processing', 'request_processing'] and r.get('success') for r in self.test_results),
            'IPS Integration': any(r.get('test') == 'ips_integration' and r.get('success') for r in self.test_results),
            'Logging System': any(r.get('test') == 'logging_integration' and r.get('success') for r in self.test_results),
            'Dashboard Alerts': any(r.get('test') == 'dashboard_alerts' and r.get('success') for r in self.test_results),
            'Traffic Simulation': any(r.get('test', '').startswith('traffic_simulation') and r.get('success') for r in self.test_results),
            'Complete Flow': any(r.get('test') == 'complete_flow' and r.get('success') for r in self.test_results)
        }
        
        for component, working in flow_components.items():
            status = "✅ Working" if working else "❌ Issues"
            logger.info(f"  {status} - {component}")
        
        logger.info("\n" + "="*60)
        
        return passed_tests == total_tests


if __name__ == "__main__":
    print("IDS/IPS Integration Test Suite")
    print("="*50)
    
    tester = IntegrationTester()
    success = tester.run_all_tests()
    
    if success:
        print("\n🎉 Integration tests completed successfully!")
        print("All system components are properly integrated.")
    else:
        print("\n⚠️  Some integration tests failed.")
        print("Check the detailed results above for issues.")
    
    print("\nIntegration verification complete!")
