"""
Test script for the Hybrid IDS/IPS API endpoints
"""

import requests
import json
import time

# Base URL for the Flask application
BASE_URL = "http://localhost:5000"

def test_packet_processing():
    """Test the packet processing API endpoint"""
    print("Testing packet processing API...")
    
    # Test data - simulate a port scan
    test_packets = [
        {
            "source_ip": "192.168.1.100",
            "destination_port": 22,
            "timestamp": time.time()
        },
        {
            "source_ip": "192.168.1.100", 
            "destination_port": 80,
            "timestamp": time.time() + 1
        },
        {
            "source_ip": "192.168.1.100",
            "destination_port": 443,
            "timestamp": time.time() + 2
        }
    ]
    
    for packet in test_packets:
        try:
            response = requests.post(f"{BASE_URL}/api/process_packet", json=packet)
            print(f"Packet {packet['destination_port']}: {response.status_code}")
            if response.status_code == 200:
                data = response.json()
                print(f"  Threats detected: {data['threats_detected']}")
        except requests.exceptions.RequestException as e:
            print(f"Error: {e}")

def test_attack_simulation():
    """Test the attack simulation API endpoint"""
    print("\nTesting attack simulation API...")
    
    attack_types = ["port_scan", "bruteforce", "distributed"]
    
    for attack_type in attack_types:
        try:
            response = requests.post(
                f"{BASE_URL}/api/simulate_attack", 
                json={"attack_type": attack_type}
            )
            print(f"Simulation {attack_type}: {response.status_code}")
            if response.status_code == 200:
                data = response.json()
                print(f"  Packets processed: {data['packets_processed']}")
                print(f"  Threats detected: {data['threats_detected']}")
        except requests.exceptions.RequestException as e:
            print(f"Error: {e}")

def test_detection_stats():
    """Test the detection statistics API endpoint"""
    print("\nTesting detection statistics API...")
    
    try:
        response = requests.get(f"{BASE_URL}/api/detection_stats")
        print(f"Stats API: {response.status_code}")
        if response.status_code == 200:
            data = response.json()
            print("Detection Statistics:")
            for key, value in data.items():
                print(f"  {key}: {value}")
    except requests.exceptions.RequestException as e:
        print(f"Error: {e}")

def test_ip_statistics():
    """Test the IP statistics API endpoint"""
    print("\nTesting IP statistics API...")
    
    test_ip = "192.168.1.100"
    try:
        response = requests.get(f"{BASE_URL}/api/ip_statistics/{test_ip}")
        print(f"IP Stats API: {response.status_code}")
        if response.status_code == 200:
            data = response.json()
            print(f"Statistics for {test_ip}:")
            for key, value in data.items():
                print(f"  {key}: {value}")
    except requests.exceptions.RequestException as e:
        print(f"Error: {e}")

def main():
    """Run all API tests"""
    print("=== Hybrid IDS/IPS API Test Suite ===\n")
    
    print("Note: Make sure the Flask application is running on http://localhost:5000")
    print("Login with admin/admin123 if prompted\n")
    
    # Test packet processing
    test_packet_processing()
    
    # Test attack simulation
    test_attack_simulation()
    
    # Test detection statistics
    test_detection_stats()
    
    # Test IP statistics
    test_ip_statistics()
    
    print("\n=== API Testing Complete ===")

if __name__ == "__main__":
    main()
