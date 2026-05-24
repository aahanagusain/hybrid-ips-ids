"""
Test script for enhanced IDS/IPS alert system
Tests color-coded alerts, threshold management, and IP blocking functionality
"""

import requests
import json
import time
from datetime import datetime

class EnhancedAlertsTester:
    """Test suite for enhanced alert system features"""
    
    def __init__(self, base_url="http://localhost:5000"):
        self.base_url = base_url
        self.session = requests.Session()
        
    def login(self):
        """Login to the system"""
        try:
            response = self.session.post(f"{self.base_url}/login", data={
                'username': 'admin',
                'password': 'admin123'
            })
            
            if response.status_code == 200:
                print("✅ Login successful")
                return True
            else:
                print(f"❌ Login failed: {response.status_code}")
                return False
        except Exception as e:
            print(f"❌ Login error: {e}")
            return False
    
    def test_threshold_management(self):
        """Test threshold management functionality"""
        print("\n=== Testing Threshold Management ===")
        
        # Test getting thresholds
        try:
            response = self.session.get(f"{self.base_url}/api/thresholds")
            if response.status_code == 200:
                thresholds = response.json()
                print(f"✅ Retrieved {thresholds.get('total', 0)} thresholds")
                
                # Test updating a threshold
                if thresholds.get('thresholds'):
                    threshold = thresholds['thresholds'][0]
                    old_value = threshold['value']
                    new_value = old_value + 1.0
                    
                    update_response = self.session.put(
                        f"{self.base_url}/api/thresholds/{threshold['name']}",
                        json={'value': new_value}
                    )
                    
                    if update_response.status_code == 200:
                        result = update_response.json()
                        if result.get('success'):
                            print(f"✅ Updated threshold {threshold['name']} from {old_value} to {new_value}")
                        else:
                            print(f"❌ Failed to update threshold: {result.get('error')}")
                    else:
                        print(f"❌ Threshold update failed: {update_response.status_code}")
                
                return True
            else:
                print(f"❌ Failed to get thresholds: {response.status_code}")
                return False
        except Exception as e:
            print(f"❌ Threshold management error: {e}")
            return False
    
    def test_ip_management(self):
        """Test IP blocking/unblocking functionality"""
        print("\n=== Testing IP Management ===")
        
        test_ip = "192.168.1.999"
        
        # Test manual IP blocking
        try:
            block_response = self.session.post(
                f"{self.base_url}/api/ip/block",
                json={'ip_address': test_ip, 'reason': 'Test block'}
            )
            
            if block_response.status_code == 200:
                result = block_response.json()
                if result.get('success'):
                    print(f"✅ Successfully blocked IP {test_ip}")
                    
                    # Test getting blocked IPs
                    blocked_response = self.session.get(f"{self.base_url}/api/ips_blocked_list")
                    if blocked_response.status_code == 200:
                        blocked_data = blocked_response.json()
                        blocked_ips = blocked_data.get('blocked_ips', [])
                        test_ip_blocked = any(ip['ip'] == test_ip for ip in blocked_ips)
                        
                        if test_ip_blocked:
                            print(f"✅ IP {test_ip} found in blocked list")
                        else:
                            print(f"❌ IP {test_ip} not found in blocked list")
                    
                    # Test manual IP unblocking
                    unblock_response = self.session.post(
                        f"{self.base_url}/api/ip/unblock",
                        json={'ip_address': test_ip, 'reason': 'Test unblock'}
                    )
                    
                    if unblock_response.status_code == 200:
                        result = unblock_response.json()
                        if result.get('success'):
                            print(f"✅ Successfully unblocked IP {test_ip}")
                        else:
                            print(f"❌ Failed to unblock IP: {result.get('error')}")
                    else:
                        print(f"❌ IP unblock failed: {unblock_response.status_code}")
                else:
                    print(f"❌ Failed to block IP: {result.get('error')}")
            else:
                print(f"❌ IP block failed: {block_response.status_code}")
                
        except Exception as e:
            print(f"❌ IP management error: {e}")
    
    def test_alert_severity_levels(self):
        """Test alert severity levels and color coding"""
        print("\n=== Testing Alert Severity Levels ===")
        
        # Create test events with different severity levels
        test_events = [
            {
                'source_ip': '192.168.1.100',
                'event_type': 'Low Severity Test',
                'severity': 'low',
                'description': 'Test low severity alert'
            },
            {
                'source_ip': '192.168.1.101',
                'event_type': 'Medium Severity Test',
                'severity': 'medium',
                'description': 'Test medium severity alert'
            },
            {
                'source_ip': '192.168.1.102',
                'event_type': 'High Severity Test',
                'severity': 'high',
                'description': 'Test high severity alert'
            },
            {
                'source_ip': '192.168.1.103',
                'event_type': 'Critical Severity Test',
                'severity': 'critical',
                'description': 'Test critical severity alert'
            }
        ]
        
        for event in test_events:
            try:
                response = self.session.post(
                    f"{self.base_url}/api/event_processor/process_custom",
                    json=event
                )
                
                if response.status_code == 200:
                    result = response.json()
                    if result.get('success'):
                        print(f"✅ Created {event['severity']} severity alert: {event['event_type']}")
                    else:
                        print(f"❌ Failed to create {event['severity']} alert: {result.get('error')}")
                else:
                    print(f"❌ Failed to create {event['severity']} alert: {response.status_code}")
                    
            except Exception as e:
                print(f"❌ Error creating {event['severity']} alert: {e}")
        
        # Test live alerts endpoint
        try:
            response = self.session.get(f"{self.base_url}/api/live_alerts")
            if response.status_code == 200:
                alerts = response.json()
                print(f"✅ Retrieved {len(alerts)} live alerts")
                
                # Check severity distribution
                severity_counts = {}
                for alert in alerts:
                    severity = alert.get('severity', 'unknown')
                    severity_counts[severity] = severity_counts.get(severity, 0) + 1
                
                print("   Severity distribution:")
                for severity, count in severity_counts.items():
                    print(f"     {severity}: {count}")
            else:
                print(f"❌ Failed to get live alerts: {response.status_code}")
                
        except Exception as e:
            print(f"❌ Error getting live alerts: {e}")
    
    def test_dashboard_integration(self):
        """Test dashboard integration with enhanced features"""
        print("\n=== Testing Dashboard Integration ===")
        
        try:
            # Test dashboard page loads
            response = self.session.get(f"{self.base_url}/")
            if response.status_code == 200:
                print("✅ Dashboard page loads successfully")
                
                # Check for enhanced features in dashboard HTML
                dashboard_html = response.text
                
                features_found = {
                    'threshold_button': 'Thresholds' in dashboard_html,
                    'ip_mgmt_button': 'IP Mgmt' in dashboard_html,
                    'color_coded_alerts': 'getSeverityColor' in dashboard_html,
                    'severity_icons': 'getSeverityIcon' in dashboard_html,
                    'modal_dialogs': 'thresholdModal' in dashboard_html
                }
                
                print("   Dashboard features:")
                for feature, found in features_found.items():
                    status = "✅" if found else "❌"
                    print(f"     {status} {feature.replace('_', ' ').title()}")
                
                all_features_found = all(features_found.values())
                if all_features_found:
                    print("✅ All enhanced dashboard features found")
                else:
                    print("⚠️  Some dashboard features missing")
                
            else:
                print(f"❌ Dashboard page failed to load: {response.status_code}")
                
        except Exception as e:
            print(f"❌ Dashboard integration error: {e}")
    
    def test_database_schema(self):
        """Test database schema for thresholds"""
        print("\n=== Testing Database Schema ===")
        
        try:
            # Check if thresholds table exists and has data
            response = self.session.get(f"{self.base_url}/api/thresholds")
            if response.status_code == 200:
                data = response.json()
                thresholds = data.get('thresholds', [])
                
                expected_thresholds = [
                    'port_scan_threshold',
                    'brute_force_threshold',
                    'dos_request_threshold',
                    'anomaly_score_threshold',
                    'auto_block_threshold'
                ]
                
                found_thresholds = [t.get('name') for t in thresholds]
                missing_thresholds = set(expected_thresholds) - set(found_thresholds)
                
                if not missing_thresholds:
                    print("✅ All expected thresholds found in database")
                else:
                    print(f"❌ Missing thresholds: {missing_thresholds}")
                
                print(f"   Found {len(thresholds)} thresholds in database")
                
            else:
                print(f"❌ Failed to check database schema: {response.status_code}")
                
        except Exception as e:
            print(f"❌ Database schema test error: {e}")
    
    def run_all_tests(self):
        """Run all enhanced alert system tests"""
        print("IDS/IPS Enhanced Alert System Test Suite")
        print("="*50)
        
        # Login first
        if not self.login():
            print("❌ Cannot proceed without login")
            return False
        
        # Run all tests
        test_results = {
            'threshold_management': self.test_threshold_management(),
            'ip_management': self.test_ip_management(),
            'alert_severity_levels': self.test_alert_severity_levels(),
            'dashboard_integration': self.test_dashboard_integration(),
            'database_schema': self.test_database_schema()
        }
        
        # Print summary
        print("\n" + "="*50)
        print("TEST SUMMARY")
        print("="*50)
        
        total_tests = len(test_results)
        passed_tests = sum(1 for result in test_results.values() if result)
        
        print(f"Total Tests: {total_tests}")
        print(f"Passed: {passed_tests}")
        print(f"Failed: {total_tests - passed_tests}")
        print(f"Success Rate: {(passed_tests/total_tests*100):.1f}%")
        
        print("\nDetailed Results:")
        for test_name, result in test_results.items():
            status = "✅ PASS" if result else "❌ FAIL"
            print(f"  {status} - {test_name.replace('_', ' ').title()}")
        
        if passed_tests == total_tests:
            print("\n🎉 All tests passed! Enhanced alert system is working correctly.")
        else:
            print("\n⚠️  Some tests failed. Check the detailed results above.")
        
        return passed_tests == total_tests


if __name__ == "__main__":
    print("Enhanced IDS/IPS Alert System Test")
    print("="*40)
    
    tester = EnhancedAlertsTester()
    success = tester.run_all_tests()
    
    if success:
        print("\n✨ Enhanced alert system is ready for use!")
        print("\nFeatures available:")
        print("  🎨 Color-coded alerts (Low/Medium/High/Critical)")
        print("  ⚙️  Admin threshold management")
        print("  🚫 Manual IP blocking/unblocking")
        print("  📊 Enhanced dashboard interface")
        print("  🔔 Real-time alert updates")
    else:
        print("\n⚠️  Some features may not be working correctly.")
        print("Please check the test results above for details.")
    
    print("\nAccess the enhanced dashboard at: http://localhost:5000")
    print("Login with: admin / admin123")
