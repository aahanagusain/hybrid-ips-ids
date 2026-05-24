"""
Debug script to test API endpoints directly
"""

import sqlite3
import json
from datetime import datetime

def test_dashboard_data_directly():
    """Test the dashboard data logic directly"""
    print("=== Testing Dashboard Data Logic ===")
    
    DATABASE = 'database/ids_ips.db'
    conn = sqlite3.connect(DATABASE)
    
    try:
        # Get attacks over time (last 24 hours)
        attacks_over_time = conn.execute('''
            SELECT 
                datetime(timestamp, 'localtime') as hour,
                COUNT(*) as count
            FROM attack_logs 
            WHERE timestamp >= datetime('now', '-24 hours')
            GROUP BY datetime(timestamp, 'localtime', 'hour')
            ORDER BY hour
        ''').fetchall()
        
        print(f"Attacks over time: {len(attacks_over_time)} records")
        for row in attacks_over_time:
            print(f"  {row[0]}: {row[1]}")
        
        # Get attack types distribution
        attack_types = conn.execute('''
            SELECT 
                attack_type,
                COUNT(*) as count
            FROM attack_logs 
            WHERE timestamp >= datetime('now', '-24 hours')
            GROUP BY attack_type
            ORDER BY count DESC
        ''').fetchall()
        
        print(f"\nAttack types: {len(attack_types)} records")
        for row in attack_types:
            print(f"  {row[0]}: {row[1]}")
        
        # Get severity distribution
        severity_dist = conn.execute('''
            SELECT 
                severity,
                COUNT(*) as count
            FROM attack_logs 
            WHERE timestamp >= datetime('now', '-24 hours')
            GROUP BY severity
        ''').fetchall()
        
        print(f"\nSeverity distribution: {len(severity_dist)} records")
        for row in severity_dist:
            print(f"  {row[0]}: {row[1]}")
        
        # Get recent alerts (last 10)
        recent_alerts = conn.execute('''
            SELECT 
                timestamp,
                source_ip,
                attack_type,
                severity,
                description,
                blocked
            FROM attack_logs 
            ORDER BY timestamp DESC 
            LIMIT 10
        ''').fetchall()
        
        print(f"\nRecent alerts: {len(recent_alerts)} records")
        for row in recent_alerts:
            print(f"  {row[0]}: {row[2]} from {row[1]}")
        
        # Get summary statistics
        total_attacks = conn.execute("SELECT COUNT(*) as count FROM attack_logs WHERE timestamp >= datetime('now', '-24 hours')").fetchone()[0]
        blocked_attacks = conn.execute("SELECT COUNT(*) as count FROM attack_logs WHERE timestamp >= datetime('now', '-24 hours') AND blocked = TRUE").fetchone()[0]
        unique_ips = conn.execute("SELECT COUNT(DISTINCT source_ip) as count FROM attack_logs WHERE timestamp >= datetime('now', '-24 hours')").fetchone()[0]
        
        print(f"\nSummary statistics:")
        print(f"  Total attacks: {total_attacks}")
        print(f"  Blocked attacks: {blocked_attacks}")
        print(f"  Unique IPs: {unique_ips}")
        
        # Format data for charts
        time_labels = [f"{row[0].split()[1]}:00" if row[0] else "Unknown" for row in attacks_over_time]
        time_data = [row[1] for row in attacks_over_time]
        
        attack_type_labels = [row[0] for row in attack_types]
        attack_type_data = [row[1] for row in attack_types]
        
        severity_labels = [row[0] for row in severity_dist]
        severity_data = [row[1] for row in severity_dist]
        
        # Format recent alerts
        alerts = []
        for alert in recent_alerts:
            alerts.append({
                'timestamp': alert[0],
                'source_ip': alert[1],
                'attack_type': alert[2],
                'severity': alert[3],
                'description': alert[4],
                'blocked': alert[5]
            })
        
        # Create the final JSON response
        response = {
            'attacks_over_time': {
                'labels': time_labels,
                'data': time_data
            },
            'attack_types': {
                'labels': attack_type_labels,
                'data': attack_type_data
            },
            'severity_distribution': {
                'labels': severity_labels,
                'data': severity_data
            },
            'recent_alerts': alerts,
            'summary': {
                'total_attacks': total_attacks,
                'blocked_attacks': blocked_attacks,
                'unique_ips': unique_ips,
                'block_rate': round((blocked_attacks / total_attacks * 100) if total_attacks > 0 else 0, 1)
            }
        }
        
        print(f"\nJSON response preview:")
        print(json.dumps(response, indent=2)[:500] + "...")
        
        return response
        
    except Exception as e:
        print(f"Error: {e}")
        return None
    finally:
        conn.close()

def test_live_alerts_directly():
    """Test the live alerts logic directly"""
    print("\n=== Testing Live Alerts Logic ===")
    
    DATABASE = 'database/ids_ips.db'
    conn = sqlite3.connect(DATABASE)
    
    try:
        alerts = conn.execute('''
            SELECT 
                timestamp,
                source_ip,
                attack_type,
                severity,
                description,
                blocked
            FROM attack_logs 
            WHERE timestamp >= datetime('now', '-5 minutes')
            ORDER BY timestamp DESC 
            LIMIT 20
        ''').fetchall()
        
        print(f"Live alerts (last 5 minutes): {len(alerts)} records")
        
        formatted_alerts = []
        for alert in alerts:
            formatted_alerts.append({
                'timestamp': alert[0],
                'source_ip': alert[1],
                'attack_type': alert[2],
                'severity': alert[3],
                'description': alert[4],
                'blocked': alert[5]
            })
        
        print(f"JSON response:")
        print(json.dumps(formatted_alerts, indent=2))
        
        return formatted_alerts
        
    except Exception as e:
        print(f"Error: {e}")
        return None
    finally:
        conn.close()

if __name__ == "__main__":
    print("API Debug Script\n")
    
    # Test dashboard data
    dashboard_data = test_dashboard_data_directly()
    
    # Test live alerts
    live_alerts = test_live_alerts_directly()
    
    print("\n=== Debug Summary ===")
    print(f"Dashboard data: {'✅ Generated' if dashboard_data else '❌ Failed'}")
    print(f"Live alerts: {'✅ Generated' if live_alerts else '❌ Failed'}")
