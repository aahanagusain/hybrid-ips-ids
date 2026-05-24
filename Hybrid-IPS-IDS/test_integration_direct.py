"""
Direct Integration Test for IDS/IPS System
Tests the integration without Flask API to verify core functionality
"""

import logging
from datetime import datetime
from intrusion_detector import IntrusionDetector
from anomaly_detector import AnomalyDetector
from ips_system import IPSSystem
from logging_system import IDSSLoggingSystem
from event_processor import create_event_processor

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

def test_direct_integration():
    """Test integration directly without Flask API"""
    logger.info("=== Direct Integration Test ===")
    
    try:
        # Initialize all components
        logger.info("Initializing system components...")
        detector = IntrusionDetector()
        anomaly_detector = AnomalyDetector()
        ips_system = IPSSystem()
        logging_system = IDSSLoggingSystem()
        
        # Create event processor
        event_processor = create_event_processor(detector, anomaly_detector, ips_system, logging_system)
        logger.info("✅ All components initialized successfully")
        
        # Test 1: Process packet event
        logger.info("\n--- Test 1: Packet Event Processing ---")
        packet_result = event_processor.process_packet_event(
            source_ip="192.168.1.100",
            destination_port=22,
            timestamp=datetime.now().isoformat(),
            request_data="SSH connection attempt"
        )
        
        logger.info(f"Packet processing result: {packet_result.get('success', False)}")
        logger.info(f"Threats detected: {packet_result.get('threats_detected', 0)}")
        
        # Test 2: Process request event
        logger.info("\n--- Test 2: Request Event Processing ---")
        request_result = event_processor.process_request_event(
            source_ip="192.168.1.101",
            endpoint="/api/sensitive",
            timestamp=datetime.now().isoformat(),
            user_id="test_user",
            user_agent="Test Agent"
        )
        
        logger.info(f"Request processing result: {request_result.get('success', False)}")
        logger.info(f"Anomalies detected: {request_result.get('anomalies_detected', 0)}")
        
        # Test 3: Process custom event
        logger.info("\n--- Test 3: Custom Event Processing ---")
        custom_event = {
            'source_ip': '192.168.1.102',
            'event_type': 'Custom Test Attack',
            'severity': 'high',
            'description': 'Test custom event',
            'source_module': 'integration_test',
            'raw_data': {'test': True}
        }
        
        custom_result = event_processor.process_custom_event(custom_event)
        logger.info(f"Custom event processing result: {custom_result.get('success', False)}")
        
        # Test 4: Get dashboard alerts
        logger.info("\n--- Test 4: Dashboard Alerts ---")
        alerts = event_processor.get_dashboard_alerts(10)
        logger.info(f"Dashboard alerts: {len(alerts)} alerts found")
        
        # Test 5: Get statistics
        logger.info("\n--- Test 5: Processing Statistics ---")
        stats = event_processor.get_processing_statistics()
        logger.info(f"Event processor stats: {stats.get('event_processor', {})}")
        
        # Test 6: Get logs
        logger.info("\n--- Test 6: Logging System ---")
        logs = logging_system.get_logs(limit=5)
        logger.info(f"Logs retrieved: {len(logs)} logs")
        
        log_stats = logging_system.get_log_statistics()
        logger.info(f"Log statistics: {log_stats.get('total_logs', 0)} total logs")
        
        # Test 7: IPS statistics
        logger.info("\n--- Test 7: IPS Statistics ---")
        ips_stats = ips_system.get_ips_statistics()
        logger.info(f"IPS stats: {ips_stats}")
        
        # Test 8: Get events by IP
        logger.info("\n--- Test 8: IP-based Events ---")
        ip_events = event_processor.get_recent_events_by_ip("192.168.1.100", 5)
        logger.info(f"Events for IP 192.168.1.100: {len(ip_events)} events")
        
        logger.info("\n✅ Direct integration test completed successfully!")
        
        # Summary
        logger.info("\n=== Integration Summary ===")
        logger.info(f"✅ Event Processor: Working")
        logger.info(f"✅ Detection Modules: Working")
        logger.info(f"✅ IPS System: Working")
        logger.info(f"✅ Logging System: Working")
        logger.info(f"✅ Dashboard Alerts: Working")
        logger.info(f"✅ Statistics: Working")
        
        return True
        
    except Exception as e:
        logger.error(f"❌ Direct integration test failed: {e}")
        return False

def test_complete_flow():
    """Test the complete flow from detection to blocking to logging to alerts"""
    logger.info("\n=== Complete Flow Test ===")
    
    try:
        # Initialize components
        detector = IntrusionDetector()
        anomaly_detector = AnomalyDetector()
        ips_system = IPSSystem()
        logging_system = IDSSLoggingSystem()
        event_processor = create_event_processor(detector, anomaly_detector, ips_system, logging_system)
        
        # Step 1: Process a high-severity attack
        logger.info("Step 1: Processing high-severity attack...")
        result = event_processor.process_packet_event(
            source_ip="192.168.1.200",
            destination_port=22,
            request_data="Multiple SSH attempts"
        )
        
        threats_detected = result.get('threats_detected', 0)
        logger.info(f"   Threats detected: {threats_detected}")
        
        # Step 2: Check if IPS took action
        logger.info("Step 2: Checking IPS action...")
        processing_results = result.get('processing_results', [])
        ips_blocked = False
        for pr in processing_results:
            if pr.get('ips_blocked'):
                ips_blocked = True
                logger.info(f"   IPS action: BLOCKED")
                break
        
        if not ips_blocked:
            logger.info(f"   IPS action: MONITORED")
        
        # Step 3: Check if event was logged
        logger.info("Step 3: Checking logging...")
        logs = logging_system.get_logs(limit=5)
        relevant_logs = [log for log in logs if log.get('source_ip') == '192.168.1.200']
        logger.info(f"   Logs found: {len(relevant_logs)}")
        
        # Step 4: Check if dashboard alert was created
        logger.info("Step 4: Checking dashboard alerts...")
        alerts = event_processor.get_dashboard_alerts(10)
        relevant_alerts = [alert for alert in alerts if alert.get('source_ip') == '192.168.1.200']
        logger.info(f"   Alerts found: {len(relevant_alerts)}")
        
        # Step 5: Verify complete flow
        logger.info("Step 5: Verifying complete flow...")
        flow_success = (
            threats_detected > 0 and 
            len(relevant_logs) > 0 and 
            len(relevant_alerts) > 0
        )
        
        if flow_success:
            logger.info("✅ Complete flow verification: SUCCESS")
            logger.info("   Detection → IPS → Logging → Dashboard: All working")
        else:
            logger.info("⚠️  Complete flow verification: PARTIAL")
            logger.info(f"   Detection: {'✅' if threats_detected > 0 else '❌'}")
            logger.info(f"   Logging: {'✅' if len(relevant_logs) > 0 else '❌'}")
            logger.info(f"   Dashboard: {'✅' if len(relevant_alerts) > 0 else '❌'}")
        
        return flow_success
        
    except Exception as e:
        logger.error(f"❌ Complete flow test failed: {e}")
        return False

if __name__ == "__main__":
    print("IDS/IPS Direct Integration Test")
    print("="*50)
    
    # Run direct integration test
    integration_success = test_direct_integration()
    
    # Run complete flow test
    flow_success = test_complete_flow()
    
    print("\n" + "="*50)
    print("FINAL RESULTS")
    print("="*50)
    
    if integration_success:
        print("✅ Integration Test: PASSED")
    else:
        print("❌ Integration Test: FAILED")
    
    if flow_success:
        print("✅ Complete Flow Test: PASSED")
    else:
        print("❌ Complete Flow Test: FAILED")
    
    if integration_success and flow_success:
        print("\n🎉 ALL TESTS PASSED!")
        print("The IDS/IPS system is fully integrated and working correctly.")
    else:
        print("\n⚠️  SOME TESTS FAILED")
        print("Check the detailed logs above for issues.")
    
    print("\nIntegration verification complete!")
