"""
Packet Data Simulator for Testing Intrusion Detection System
Generates realistic network traffic patterns including attacks
"""

import time
import random
from datetime import datetime, timedelta
import json

class PacketSimulator:
    """
    Simulates network packet data for testing intrusion detection
    """
    
    def __init__(self):
        self.common_ports = [20, 21, 22, 23, 25, 53, 80, 110, 143, 443, 993, 995]
        self.suspicious_ports = list(range(1, 1024))
        self.attacker_ips = [
            "192.168.1.100", "192.168.1.101", "10.0.0.50",
            "172.16.0.25", "203.0.113.10"
        ]
        self.normal_ips = [
            "192.168.1.10", "192.168.1.11", "192.168.1.12",
            "10.0.0.10", "10.0.0.11", "172.16.0.10"
        ]
        
    def generate_normal_traffic(self, count=100, start_time=None):
        """
        Generate normal network traffic
        
        Args:
            count (int): Number of packets to generate
            start_time (float): Starting timestamp
        
        Returns:
            list: List of normal traffic packets
        """
        if start_time is None:
            start_time = time.time()
        
        packets = []
        
        for i in range(count):
            # Random normal IP
            source_ip = random.choice(self.normal_ips)
            
            # Common destination port
            dest_port = random.choice(self.common_ports)
            
            # Random timestamp within realistic range
            timestamp = start_time + i * random.uniform(0.1, 5.0)
            
            packet = {
                'source_ip': source_ip,
                'destination_port': dest_port,
                'timestamp': timestamp,
                'packet_size': random.randint(64, 1500),
                'protocol': random.choice(['TCP', 'UDP']),
                'is_attack': False
            }
            
            packets.append(packet)
        
        return packets
    
    def generate_port_scan(self, attacker_ip=None, ports_scanned=15, start_time=None):
        """
        Generate port scan attack traffic
        
        Args:
            attacker_ip (str): Source IP of attacker
            ports_scanned (int): Number of ports to scan
            start_time (float): Starting timestamp
        
        Returns:
            list: List of port scan packets
        """
        if attacker_ip is None:
            attacker_ip = random.choice(self.attacker_ips)
        
        if start_time is None:
            start_time = time.time()
        
        packets = []
        
        # Select random ports to scan
        scan_ports = random.sample(self.suspicious_ports, min(ports_scanned, len(self.suspicious_ports)))
        
        for i, port in enumerate(scan_ports):
            timestamp = start_time + i * random.uniform(0.5, 2.0)
            
            packet = {
                'source_ip': attacker_ip,
                'destination_port': port,
                'timestamp': timestamp,
                'packet_size': random.randint(40, 100),  # Smaller packets for scanning
                'protocol': 'TCP',
                'is_attack': True,
                'attack_type': 'port_scan'
            }
            
            packets.append(packet)
        
        return packets
    
    def generate_bruteforce_attack(self, attacker_ip=None, attempts=7, target_port=22, start_time=None):
        """
        Generate brute force attack traffic
        
        Args:
            attacker_ip (str): Source IP of attacker
            attempts (int): Number of login attempts
            target_port (int): Target service port
            start_time (float): Starting timestamp
        
        Returns:
            list: List of brute force packets
        """
        if attacker_ip is None:
            attacker_ip = random.choice(self.attacker_ips)
        
        if start_time is None:
            start_time = time.time()
        
        packets = []
        
        for i in range(attempts):
            timestamp = start_time + i * random.uniform(1.0, 10.0)
            
            # All attempts fail except maybe the last one (realistic)
            success = (i == attempts - 1) and random.random() < 0.1
            
            packet = {
                'source_ip': attacker_ip,
                'destination_port': target_port,
                'timestamp': timestamp,
                'packet_size': random.randint(200, 800),
                'protocol': 'TCP',
                'is_attack': True,
                'attack_type': 'bruteforce',
                'failed_login': not success,
                'login_attempt': True
            }
            
            packets.append(packet)
        
        return packets
    
    def generate_distributed_attack(self, num_attackers=5, packets_per_attacker=20, start_time=None):
        """
        Generate distributed attack traffic
        
        Args:
            num_attackers (int): Number of attacking IPs
            packets_per_attacker (int): Packets per attacker
            start_time (float): Starting timestamp
        
        Returns:
            list: List of distributed attack packets
        """
        if start_time is None:
            start_time = time.time()
        
        packets = []
        attacker_ips = random.sample(self.attacker_ips, min(num_attackers, len(self.attacker_ips)))
        
        for attacker_idx, attacker_ip in enumerate(attacker_ips):
            attacker_start = start_time + attacker_idx * 2  # Stagger start times
            
            for i in range(packets_per_attacker):
                timestamp = attacker_start + i * random.uniform(0.1, 1.0)
                dest_port = random.choice([80, 443, 22, 21])  # Common services
                
                packet = {
                    'source_ip': attacker_ip,
                    'destination_port': dest_port,
                    'timestamp': timestamp,
                    'packet_size': random.randint(100, 500),
                    'protocol': 'TCP',
                    'is_attack': True,
                    'attack_type': 'distributed'
                }
                
                packets.append(packet)
        
        return packets
    
    def generate_suspicious_activity(self, attacker_ip=None, request_rate=120, duration=60, start_time=None):
        """
        Generate suspicious high-frequency requests
        
        Args:
            attacker_ip (str): Source IP of attacker
            request_rate (int): Requests per minute
            duration (int): Duration in seconds
            start_time (float): Starting timestamp
        
        Returns:
            list: List of suspicious activity packets
        """
        if attacker_ip is None:
            attacker_ip = random.choice(self.attacker_ips)
        
        if start_time is None:
            start_time = time.time()
        
        packets = []
        total_requests = int(request_rate * duration / 60)
        
        for i in range(total_requests):
            timestamp = start_time + (i * duration / total_requests)
            dest_port = random.choice([80, 443])  # Web services
            
            packet = {
                'source_ip': attacker_ip,
                'destination_port': dest_port,
                'timestamp': timestamp,
                'packet_size': random.randint(300, 1200),
                'protocol': 'TCP',
                'is_attack': True,
                'attack_type': 'suspicious_activity'
            }
            
            packets.append(packet)
        
        return packets
    
    def generate_mixed_traffic(self, duration_minutes=10):
        """
        Generate mixed traffic with normal and attack patterns
        
        Args:
            duration_minutes (int): Duration of simulation in minutes
        
        Returns:
            list: List of all packets
        """
        start_time = time.time()
        all_packets = []
        
        # Generate normal traffic throughout
        normal_packets = self.generate_normal_traffic(
            count=200, 
            start_time=start_time
        )
        all_packets.extend(normal_packets)
        
        # Insert port scan at 2 minutes
        port_scan = self.generate_port_scan(
            ports_scanned=12,
            start_time=start_time + 120
        )
        all_packets.extend(port_scan)
        
        # Insert brute force at 4 minutes
        brute_force = self.generate_bruteforce_attack(
            attempts=6,
            start_time=start_time + 240
        )
        all_packets.extend(brute_force)
        
        # Insert suspicious activity at 6 minutes
        suspicious = self.generate_suspicious_activity(
            request_rate=150,
            duration=30,
            start_time=start_time + 360
        )
        all_packets.extend(suspicious)
        
        # Insert distributed attack at 8 minutes
        distributed = self.generate_distributed_attack(
            num_attackers=3,
            packets_per_attacker=15,
            start_time=start_time + 480
        )
        all_packets.extend(distributed)
        
        # Sort all packets by timestamp
        all_packets.sort(key=lambda x: x['timestamp'])
        
        return all_packets
    
    def save_packets_to_file(self, packets, filename='logs/simulated_packets.json'):
        """
        Save generated packets to file for analysis
        
        Args:
            packets (list): List of packets to save
            filename (str): Output filename
        """
        import os
        os.makedirs(os.path.dirname(filename), exist_ok=True)
        
        with open(filename, 'w') as f:
            json.dump(packets, f, indent=2, default=str)
        
        print(f"Saved {len(packets)} packets to {filename}")
    
    def create_test_scenarios(self):
        """
        Create various test scenarios for comprehensive testing
        
        Returns:
            dict: Dictionary containing different test scenarios
        """
        scenarios = {}
        
        # Scenario 1: Pure normal traffic
        scenarios['normal_only'] = self.generate_normal_traffic(count=100)
        
        # Scenario 2: Port scan only
        scenarios['port_scan_only'] = self.generate_port_scan(ports_scanned=15)
        
        # Scenario 3: Brute force only
        scenarios['bruteforce_only'] = self.generate_bruteforce_attack(attempts=6)
        
        # Scenario 4: Mixed traffic
        scenarios['mixed_traffic'] = self.generate_mixed_traffic(duration_minutes=5)
        
        # Scenario 5: High-intensity attack
        scenarios['high_intensity'] = []
        scenarios['high_intensity'].extend(self.generate_port_scan(ports_scanned=25))
        scenarios['high_intensity'].extend(self.generate_bruteforce_attack(attempts=10))
        scenarios['high_intensity'].extend(self.generate_distributed_attack(num_attackers=8))
        
        return scenarios


def test_detection_system():
    """
    Test the intrusion detection system with simulated data
    """
    print("=== Intrusion Detection System Test ===\n")
    
    # Import the detector
    from intrusion_detector import IntrusionDetector
    
    # Create simulator and detector
    simulator = PacketSimulator()
    detector = IntrusionDetector()
    
    # Test scenarios
    scenarios = simulator.create_test_scenarios()
    
    for scenario_name, packets in scenarios.items():
        print(f"Testing scenario: {scenario_name.upper()}")
        print(f"Packets: {len(packets)}")
        
        threats_detected = 0
        attack_types = set()
        
        # Process each packet
        for packet in packets:
            request_data = None
            if packet.get('login_attempt'):
                request_data = {'failed_login': packet.get('failed_login', True)}
            
            threats = detector.process_packet(
                packet['source_ip'],
                packet['destination_port'],
                packet['timestamp'],
                request_data
            )
            
            if threats:
                threats_detected += len(threats)
                for threat in threats:
                    attack_types.add(threat['attack_type'])
        
        print(f"Threats detected: {threats_detected}")
        print(f"Attack types: {list(attack_types) if attack_types else 'None'}")
        print("-" * 50)
    
    # Print final statistics
    print("\nFinal Detection Statistics:")
    stats = detector.get_all_statistics()
    for key, value in stats.items():
        print(f"{key}: {value}")


if __name__ == "__main__":
    # Run the test
    test_detection_system()
    
    # Generate and save sample data
    print("\nGenerating sample packet data...")
    simulator = PacketSimulator()
    mixed_traffic = simulator.generate_mixed_traffic(duration_minutes=15)
    simulator.save_packets_to_file(mixed_traffic)
    
    print("\nPacket simulation completed!")
