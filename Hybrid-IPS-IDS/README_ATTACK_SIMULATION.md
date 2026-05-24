# IDS/IPS Attack Simulation Guide

## Overview
The `simulate_attack.py` script is designed to test the IDS/IPS system by simulating various types of attacks. It feeds data into the detection system and triggers alerts and blocking mechanisms.

## Usage

### Basic Usage
```bash
python simulate_attack.py <attack_type>
```

### Available Attack Types
- `port_scan` - Simulates port scanning attacks
- `dos_attack` - Simulates Denial of Service attacks
- `brute_force` - Simulates brute force attacks
- `web_attacks` - Simulates web application attacks
- `mixed_attack` - Simulates mixed attack patterns

### Examples

#### Port Scan Simulation
```bash
python simulate_attack.py port_scan
```

#### DoS Attack Simulation
```bash
python simulate_attack.py dos_attack --threads 30 --requests 100
```

#### Brute Force Simulation
```bash
python simulate_attack.py brute_force --attempts 20
```

#### Web Attacks Simulation
```bash
python simulate_attack.py web_attacks
```

#### Mixed Attack Simulation
```bash
python simulate_attack.py mixed_attack
```

### Command Line Options

| Option | Description | Default |
|--------|-------------|---------|
| `attack_type` | Type of attack to simulate | Required |
| `--url` | Base URL of IDS/IPS system | `http://localhost:5000` |
| `--username` | Username for authentication | `admin` |
| `--password` | Password for authentication | `admin123` |
| `--threads` | Number of threads for DoS attacks | `20` |
| `--requests` | Requests per thread for DoS attacks | `50` |
| `--attempts` | Attempts per port for brute force | `10` |
| `--verbose, -v` | Enable verbose logging | False |

### Advanced Usage

#### Custom Target Configuration
You can modify the attack configurations in the script to target different IPs or ports:

```python
self.attack_configs['port_scan']['target_ips'] = ['192.168.1.100', '10.0.0.50']
self.attack_configs['port_scan']['ports'] = [21, 22, 23, 25, 53, 80, 443]
```

#### Custom Attack Parameters
```bash
python simulate_attack.py dos_attack --threads 50 --requests 200 --verbose
```

## Attack Types Explained

### 1. Port Scan Simulation
- **Purpose**: Tests detection of port scanning activities
- **Method**: Sends packets to multiple ports on target IPs
- **Detection**: Triggers intrusion detection system
- **Expected Outcome**: Port scan alerts and potential IPS blocking

### 2. DoS Attack Simulation
- **Purpose**: Tests detection of high-frequency requests
- **Method**: Sends rapid requests to multiple endpoints using multiple threads
- **Detection**: Triggers anomaly detection system
- **Expected Outcome**: Anomaly alerts and rate limiting

### 3. Brute Force Simulation
- **Purpose**: Tests detection of repeated login attempts
- **Method**: Sends multiple attempts to common service ports
- **Detection**: Triggers intrusion detection for suspicious patterns
- **Expected Outcome**: Brute force alerts and IP blocking

### 4. Web Attacks Simulation
- **Purpose**: Tests detection of web application attacks
- **Method**: Sends malicious payloads to web endpoints
- **Detection**: Triggers anomaly detection and intrusion detection
- **Expected Outcome**: Web attack alerts and payload blocking

### 5. Mixed Attack Simulation
- **Purpose**: Tests system with multiple attack types
- **Method**: Executes all attack types in sequence
- **Detection**: Tests comprehensive detection capabilities
- **Expected Outcome**: Multiple alert types and system stress testing

## Expected System Responses

### Detection System Responses
- **Threat Detection**: Attacks should be identified by detection modules
- **Alert Generation**: Real-time alerts should appear in dashboard
- **Severity Classification**: Attacks should be classified by severity level

### IPS System Responses
- **IP Blocking**: High/medium severity attacks should trigger IP blocking
- **Rate Limiting**: DoS attacks should trigger rate limiting
- **Automatic Response**: System should automatically respond to threats

### Logging System Responses
- **Event Logging**: All attacks should be logged with full details
- **Text Backup**: Logs should be saved to text files
- **Statistics**: Attack statistics should be updated

### Dashboard Responses
- **Real-time Alerts**: Live alerts should appear immediately
- **Chart Updates**: Charts should update with attack data
- **Statistics Display**: Dashboard should show updated statistics

## Monitoring the Simulation

### During Simulation
- Watch the console output for real-time feedback
- Monitor the Flask application logs
- Check the dashboard for live alerts

### After Simulation
- Review the simulation summary statistics
- Check the dashboard for attack patterns
- Examine the logs for detailed attack information
- Verify IPS blocking effectiveness

## Troubleshooting

### Common Issues

#### Authentication Failed
```
❌ Authentication failed: 401
```
**Solution**: Ensure the Flask application is running and credentials are correct.

#### Connection Refused
```
❌ Authentication error: Connection refused
```
**Solution**: Start the Flask application with `python app.py`.

#### No Threats Detected
```
Threats triggered: 0
```
**Solution**: This is normal for some attack patterns. Try `mixed_attack` for better results.

#### High Failure Rate
```
Failed Requests: 45
```
**Solution**: Check Flask application logs and reduce attack intensity.

### Debug Mode
Enable verbose logging for detailed information:
```bash
python simulate_attack.py mixed_attack --verbose
```

## Integration with Detection System

The attack simulator integrates with the IDS/IPS system through:

1. **Packet Processing API** (`/api/process_packet`)
   - Used for port scans and brute force attacks
   - Feeds data directly to intrusion detection module

2. **Request Processing API** (`/api/process_request`)
   - Used for DoS and web attacks
   - Feeds data to anomaly detection module

3. **Event Processor API** (`/api/event_processor/process_custom`)
   - Used for custom attack scenarios
   - Triggers complete detection pipeline

## Safety Considerations

- The simulator uses fake IP addresses and safe payloads
- All attacks are simulated against the detection system only
- No actual network traffic is generated outside the test environment
- IPS blocking is in simulation mode by default

## Performance Impact

- **Light Attacks**: Minimal impact, suitable for continuous testing
- **Heavy Attacks**: May cause temporary system load
- **Mixed Attacks**: Comprehensive testing with moderate impact

## Best Practices

1. **Start with light attacks** to verify system responsiveness
2. **Monitor system resources** during heavy simulations
3. **Review logs** after each simulation to verify detection
4. **Use mixed attacks** for comprehensive testing
5. **Clear alerts** between test runs for clean results

## Example Output

```
🚀 Starting port_scan attack simulation...
✅ Authentication successful
🔍 Starting port scan simulation...
Scanning 192.168.1.100...
   🚨 1 threats detected for 192.168.1.100:22
   🚨 1 threats detected for 192.168.1.100:80
✅ Port scan completed. Threats triggered: 8

📋 Checking system status after attack...
📊 System Statistics:
   Event Processor: 15 events
   Threats Detected: 8
   IPS Blocks: 3
   Logging System: 15 logs
🛡️  IPS Status:
   Blocked IPs: 3
   Auto-blocking: Enabled
🚨 Recent Alerts: 8
   - Port Scan from 192.168.1.100 (high)
   - Port Scan from 192.168.1.100 (medium)

============================================================
ATTACK SIMULATION SUMMARY
============================================================
Duration: 12.45 seconds
Total Requests: 104
Successful Requests: 104
Failed Requests: 0
Threats Triggered: 8
IPS Blocks: 3
Success Rate: 100.0%
============================================================
✅ Attack simulation completed successfully!
```
