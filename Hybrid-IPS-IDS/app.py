"""
Hybrid IDS/IPS Flask Application
A comprehensive cybersecurity system for monitoring and blocking malicious activities
"""

from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify
import sqlite3
import os
import time
import random
import logging
from datetime import datetime
from functools import wraps
from werkzeug.security import generate_password_hash, check_password_hash
from intrusion_detector import IntrusionDetector
from anomaly_detector import AnomalyDetector
from ips_system import IPSSystem
from logging_system import IDSSLoggingSystem
from event_processor import EventProcessor, create_event_processor

# Configure logging
logger = logging.getLogger(__name__)

app = Flask(__name__)
app.secret_key = 'your-secret-key-here-change-in-production'

# Database configuration
DATABASE = 'database/ids_ips_unified.db'

# Initialize system components
detector = IntrusionDetector()
anomaly_detector = AnomalyDetector()
ips_system = IPSSystem()
logging_system = IDSSLoggingSystem()

# Initialize unified event processor
event_processor = create_event_processor(detector, anomaly_detector, ips_system, logging_system)

def get_db_connection():
    """Create database connection"""
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn

def init_database():
    """Initialize database with required tables"""
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Create admin_users table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS admin_users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    
    # Create attack_logs table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS attack_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            source_ip TEXT NOT NULL,
            attack_type TEXT NOT NULL,
            severity TEXT DEFAULT 'medium',
            description TEXT,
            blocked BOOLEAN DEFAULT FALSE
        )
    ''')
    
    # Create blocked_ips table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS blocked_ips (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_address TEXT UNIQUE NOT NULL,
            blocked_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            reason TEXT,
            unblocked_at DATETIME,
            is_active BOOLEAN DEFAULT TRUE
        )
    ''')
    
    # Create detection_thresholds table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS detection_thresholds (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            threshold_name TEXT UNIQUE NOT NULL,
            threshold_value REAL NOT NULL,
            threshold_type TEXT DEFAULT 'numeric',
            description TEXT,
            updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            updated_by TEXT
        )
    ''')
    
    # Insert default admin user if not exists
    cursor.execute('SELECT COUNT(*) FROM admin_users WHERE username = ?', ('admin',))
    if cursor.fetchone()[0] == 0:
        default_password_hash = generate_password_hash('admin123')
        cursor.execute('INSERT INTO admin_users (username, password_hash) VALUES (?, ?)', 
                     ('admin', default_password_hash))
    
    # Insert default detection thresholds if not exists
    default_thresholds = [
        ('port_scan_threshold', 5.0, 'numeric', 'Number of ports scanned before triggering alert'),
        ('brute_force_threshold', 3.0, 'numeric', 'Failed login attempts before triggering alert'),
        ('dos_request_threshold', 50.0, 'numeric', 'Requests per minute before triggering DoS alert'),
        ('anomaly_score_threshold', 0.7, 'numeric', 'Anomaly score threshold for detection'),
        ('auto_block_threshold', 0.8, 'numeric', 'Severity threshold for automatic IP blocking')
    ]
    
    for name, value, type_desc, desc in default_thresholds:
        cursor.execute('SELECT COUNT(*) FROM detection_thresholds WHERE threshold_name = ?', (name,))
        if cursor.fetchone()[0] == 0:
            cursor.execute('''
                INSERT INTO detection_thresholds 
                (threshold_name, threshold_value, threshold_type, description, updated_by)
                VALUES (?, ?, ?, ?, ?)
            ''', (name, value, type_desc, desc, 'system'))
    
    conn.commit()
    conn.close()

def login_required(f):
    """Decorator to require login for routes"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        # Check if user is logged in
        if 'logged_in' not in session or not session['logged_in']:
            flash('Please log in to access this page.', 'warning')
            return redirect(url_for('login'))
        
        # Optional: Check session timeout (30 minutes)
        if 'last_activity' in session:
            last_activity = session['last_activity']
            if time.time() - last_activity > 1800:  # 30 minutes
                session.clear()
                flash('Session expired. Please log in again.', 'warning')
                return redirect(url_for('login'))
        
        # Update last activity
        session['last_activity'] = time.time()
        return f(*args, **kwargs)
    return decorated_function

@app.route('/')
@login_required
def dashboard():
    """Main dashboard showing system overview"""
    # The new dashboard template loads data via API endpoints
    # This route just renders the template
    return render_template('dashboard.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    """Admin login page"""
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        
        conn = get_db_connection()
        user = conn.execute('''
            SELECT * FROM admin_users 
            WHERE username = ?
        ''', (username,)).fetchone()
        
        if user and check_password_hash(user['password_hash'], password):
            session['logged_in'] = True
            session['username'] = username
            session['last_activity'] = time.time()
            session.permanent = True  # Make session permanent
            flash('Login successful!', 'success')
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid credentials!', 'error')
        
        conn.close()
    
    return render_template('login.html')

@app.route('/logout')
def logout():
    """Logout and clear session"""
    session.clear()
    flash('You have been logged out.', 'info')
    return redirect(url_for('login'))

@app.route('/admin/change_password', methods=['GET', 'POST'])
@login_required
def change_password():
    """Change admin password"""
    if request.method == 'POST':
        current_password = request.form['current_password']
        new_password = request.form['new_password']
        confirm_password = request.form['confirm_password']
        
        # Validate inputs
        if not all([current_password, new_password, confirm_password]):
            flash('All fields are required.', 'error')
            return render_template('change_password.html')
        
        if new_password != confirm_password:
            flash('New passwords do not match.', 'error')
            return render_template('change_password.html')
        
        if len(new_password) < 6:
            flash('Password must be at least 6 characters long.', 'error')
            return render_template('change_password.html')
        
        # Verify current password
        conn = get_db_connection()
        user = conn.execute('''
            SELECT * FROM admin_users WHERE username = ?
        ''', (session['username'],)).fetchone()
        
        if user and check_password_hash(user['password_hash'], current_password):
            # Update password
            new_password_hash = generate_password_hash(new_password)
            conn.execute('''
                UPDATE admin_users SET password_hash = ? WHERE username = ?
            ''', (new_password_hash, session['username']))
            conn.commit()
            
            flash('Password changed successfully!', 'success')
            return redirect(url_for('dashboard'))
        else:
            flash('Current password is incorrect.', 'error')
        
        conn.close()
    
    return render_template('change_password.html')

@app.route('/admin/add_user', methods=['GET', 'POST'])
@login_required
def add_user():
    """Add new admin user (only for main admin)"""
    # Only allow main admin to add users
    if session['username'] != 'admin':
        flash('Only the main admin can add users.', 'error')
        return redirect(url_for('dashboard'))
    
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        
        # Validate inputs
        if not all([username, password]):
            flash('Username and password are required.', 'error')
            return render_template('add_user.html')
        
        if len(password) < 6:
            flash('Password must be at least 6 characters long.', 'error')
            return render_template('add_user.html')
        
        conn = get_db_connection()
        
        # Check if user already exists
        existing_user = conn.execute('''
            SELECT COUNT(*) as count FROM admin_users WHERE username = ?
        ''', (username,)).fetchone()
        
        if existing_user['count'] > 0:
            flash('Username already exists.', 'error')
        else:
            # Add new user
            password_hash = generate_password_hash(password)
            conn.execute('''
                INSERT INTO admin_users (username, password_hash)
                VALUES (?, ?)
            ''', (username, password_hash))
            conn.commit()
            
            flash(f'User {username} added successfully!', 'success')
            return redirect(url_for('dashboard'))
        
        conn.close()
    
    return render_template('add_user.html')

@app.route('/logs')
@login_required
def logs():
    """View all attack logs with filtering"""
    conn = get_db_connection()
    
    # Get filter parameters
    attack_type = request.args.get('attack_type', '')
    severity = request.args.get('severity', '')
    
    # Build query
    query = 'SELECT * FROM attack_logs WHERE 1=1'
    params = []
    
    if attack_type:
        query += ' AND attack_type = ?'
        params.append(attack_type)
    
    if severity:
        query += ' AND severity = ?'
        params.append(severity)
    
    query += ' ORDER BY timestamp DESC'
    
    logs = conn.execute(query, params).fetchall()
    
    # Get unique attack types and severities for filters
    attack_types = conn.execute('SELECT DISTINCT attack_type FROM attack_logs').fetchall()
    severities = conn.execute('SELECT DISTINCT severity FROM attack_logs').fetchall()
    
    conn.close()
    
    return render_template('logs.html', 
                         logs=logs, 
                         attack_types=attack_types,
                         severities=severities,
                         current_attack_type=attack_type,
                         current_severity=severity)

@app.route('/blocked')
@login_required
def blocked():
    """View all blocked IPs"""
    conn = get_db_connection()
    blocked_ips = conn.execute('''
        SELECT * FROM blocked_ips 
        ORDER BY blocked_at DESC
    ''').fetchall()
    conn.close()
    
    return render_template('blocked.html', blocked_ips=blocked_ips)

@app.route('/block_ip', methods=['POST'])
@login_required
def block_ip():
    """Block an IP address"""
    ip_address = request.form['ip_address']
    reason = request.form.get('reason', 'Manual block by admin')
    permanent = request.form.get('permanent') == 'on'
    
    conn = get_db_connection()
    try:
        conn.execute('''
            INSERT OR IGNORE INTO blocked_ips (ip_address, reason, permanent)
            VALUES (?, ?, ?)
        ''', (ip_address, reason, permanent))
        conn.commit()
        flash(f'IP {ip_address} has been blocked.', 'success')
    except sqlite3.Error as e:
        flash(f'Error blocking IP: {str(e)}', 'error')
    finally:
        conn.close()
    
    return redirect(url_for('blocked'))

@app.route('/unblock_ip/<int:ip_id>')
@login_required
def unblock_ip(ip_id):
    """Unblock an IP address"""
    conn = get_db_connection()
    try:
        conn.execute('DELETE FROM blocked_ips WHERE id = ?', (ip_id,))
        conn.commit()
        flash('IP has been unblocked.', 'success')
    except sqlite3.Error as e:
        flash(f'Error unblocking IP: {str(e)}', 'error')
    finally:
        conn.close()
    
    return redirect(url_for('blocked'))

@app.route('/api/log_attack', methods=['POST'])
def log_attack():
    """API endpoint to log attacks (for external systems)"""
    data = request.get_json()
    
    if not data or not all(k in data for k in ['source_ip', 'attack_type', 'severity']):
        return jsonify({'error': 'Missing required fields'}), 400
    
    conn = get_db_connection()
    try:
        conn.execute('''
            INSERT INTO attack_logs (source_ip, attack_type, severity, description)
            VALUES (?, ?, ?, ?)
        ''', (data['source_ip'], data['attack_type'], data['severity'], data.get('description', '')))
        conn.commit()
        return jsonify({'success': True}), 201
    except sqlite3.Error as e:
        return jsonify({'error': str(e)}), 500
    finally:
        conn.close()

@app.route('/api/process_packet', methods=['POST'])
@login_required
def process_packet():
    """Process network packet through unified event processor"""
    data = request.get_json()
    
    if not data or 'source_ip' not in data or 'destination_port' not in data:
        return jsonify({'error': 'Missing required fields: source_ip, destination_port'}), 400
    
    source_ip = data['source_ip']
    destination_port = data['destination_port']
    timestamp = data.get('timestamp', None)
    request_data = data.get('request_data', None)
    
    # Process packet through unified event processor
    try:
        result = event_processor.process_packet_event(
            source_ip, destination_port, timestamp, request_data
        )
        
        # Also add to legacy database for compatibility
        if result.get('success') and result.get('threats_detected', 0) > 0:
            conn = get_db_connection()
            try:
                for threat in result.get('threats', []):
                    processing_result = None
                    for pr in result.get('processing_results', []):
                        if (pr.get('source_ip') == threat['source_ip'] and 
                            pr.get('event_type') == threat['attack_type']):
                            processing_result = pr
                            break
                    
                    blocked = processing_result.get('ips_blocked', False) if processing_result else False
                    
                    conn.execute('''
                        INSERT INTO attack_logs (source_ip, attack_type, severity, description, blocked)
                        VALUES (?, ?, ?, ?, ?)
                    ''', (threat['source_ip'], threat['attack_type'], threat['severity'], 
                          threat['description'], blocked))
                conn.commit()
            except Exception as e:
                logger.error(f"Legacy database error: {e}")
            finally:
                conn.close()
        
        return jsonify(result)
        
    except Exception as e:
        logger.error(f"Error processing packet: {e}")
        return jsonify({'error': f'Processing error: {str(e)}'}), 500

@app.route('/detection')
@login_required
def detection():
    """Intrusion detection system management page"""
    stats = detector.get_all_statistics()
    return render_template('detection.html', stats=stats)

@app.route('/api/detection_stats')
@login_required
def detection_stats():
    """API endpoint to get detection statistics"""
    return jsonify(detector.get_all_statistics())

@app.route('/api/dashboard_data')
@login_required
def dashboard_data():
    """API endpoint to get comprehensive dashboard data"""
    conn = get_db_connection()
    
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
    
    # Get severity distribution
    severity_dist = conn.execute('''
        SELECT 
            severity,
            COUNT(*) as count
        FROM attack_logs 
        WHERE timestamp >= datetime('now', '-24 hours')
        GROUP BY severity
    ''').fetchall()
    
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
    
    # Get summary statistics
    total_attacks = conn.execute("SELECT COUNT(*) as count FROM attack_logs WHERE timestamp >= datetime('now', '-24 hours')").fetchone()[0]
    blocked_attacks = conn.execute("SELECT COUNT(*) as count FROM attack_logs WHERE timestamp >= datetime('now', '-24 hours') AND blocked = TRUE").fetchone()[0]
    unique_ips = conn.execute("SELECT COUNT(DISTINCT source_ip) as count FROM attack_logs WHERE timestamp >= datetime('now', '-24 hours')").fetchone()[0]
    
    conn.close()
    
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
    
    return jsonify({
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
    })

@app.route('/api/live_alerts')
@login_required
def live_alerts():
    """API endpoint to get live alerts from event processor and database"""
    try:
        # Get alerts from event processor dashboard queue
        processor_alerts = event_processor.get_dashboard_alerts(20)
        
        # Also get recent alerts from database for comprehensive coverage
        conn = get_db_connection()
        db_alerts = conn.execute('''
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
        conn.close()
        
        # Format database alerts
        formatted_db_alerts = []
        for alert in db_alerts:
            formatted_db_alerts.append({
                'timestamp': alert[0],
                'source_ip': alert[1],
                'attack_type': alert[2],
                'severity': alert[3],
                'description': alert[4],
                'blocked': alert[5],
                'source': 'database'
            })
        
        # Combine and deduplicate alerts
        all_alerts = []
        seen = set()
        
        # Add processor alerts first (more recent)
        for alert in processor_alerts:
            key = f"{alert.get('source_ip')}-{alert.get('event_type')}-{alert.get('timestamp')}"
            if key not in seen:
                alert['source'] = 'event_processor'
                all_alerts.append(alert)
                seen.add(key)
        
        # Add database alerts
        for alert in formatted_db_alerts:
            key = f"{alert.get('source_ip')}-{alert.get('attack_type')}-{alert.get('timestamp')}"
            if key not in seen:
                all_alerts.append(alert)
                seen.add(key)
        
        # Sort by timestamp (most recent first)
        all_alerts.sort(key=lambda x: x.get('timestamp', ''), reverse=True)
        
        return jsonify(all_alerts[:20])  # Return top 20
        
    except Exception as e:
        logger.error(f"Error getting live alerts: {e}")
        return jsonify([])

@app.route('/api/ip_statistics/<ip_address>')
@login_required
def ip_statistics(ip_address):
    """API endpoint to get statistics for specific IP"""
    stats = detector.get_ip_statistics(ip_address)
    return jsonify(stats)

@app.route('/simulate_attack')
@login_required
def simulate_attack():
    """Simulate various attack types for testing"""
    return render_template('simulate.html')

@app.route('/api/simulate_attack', methods=['POST'])
@login_required
def simulate_attack_api():
    """API endpoint to simulate attacks"""
    from packet_simulator import PacketSimulator
    
    attack_type = request.get_json().get('attack_type', 'port_scan')
    simulator = PacketSimulator()
    
    if attack_type == 'port_scan':
        packets = simulator.generate_port_scan(ports_scanned=15)
    elif attack_type == 'bruteforce':
        packets = simulator.generate_bruteforce_attack(attempts=6)
    elif attack_type == 'distributed':
        packets = simulator.generate_distributed_attack(num_attackers=3)
    else:
        return jsonify({'error': 'Unknown attack type'}), 400
    
    # Process packets through detector
    total_threats = 0
    for packet in packets:
        request_data = {'failed_login': packet.get('failed_login', False)} if packet.get('login_attempt') else None
        threats = detector.process_packet(
            packet['source_ip'], 
            packet['destination_port'], 
            packet['timestamp'], 
            request_data
        )
        total_threats += len(threats)
    
    return jsonify({
        'packets_processed': len(packets),
        'threats_detected': total_threats,
        'attack_type': attack_type
    })

@app.route('/api/process_request', methods=['POST'])
@login_required
def process_request():
    """Process HTTP request through unified event processor"""
    data = request.get_json()
    
    if not data or 'source_ip' not in data or 'endpoint' not in data:
        return jsonify({'error': 'Missing required fields: source_ip, endpoint'}), 400
    
    source_ip = data['source_ip']
    endpoint = data['endpoint']
    timestamp = data.get('timestamp', None)
    user_id = data.get('user_id', None)
    user_agent = data.get('user_agent', None)
    
    # Process request through unified event processor
    try:
        result = event_processor.process_request_event(
            source_ip, endpoint, timestamp, user_id, user_agent
        )
        
        # Also add to legacy database for compatibility
        if result.get('success') and result.get('anomalies_detected', 0) > 0:
            conn = get_db_connection()
            try:
                for anomaly in result.get('anomalies', []):
                    processing_result = None
                    for pr in result.get('processing_results', []):
                        if (pr.get('source_ip') == anomaly['source_ip'] and 
                            pr.get('event_type') == anomaly['anomaly_type']):
                            processing_result = pr
                            break
                    
                    blocked = processing_result.get('ips_blocked', False) if processing_result else False
                    
                    conn.execute('''
                        INSERT INTO attack_logs (source_ip, attack_type, severity, description, blocked)
                        VALUES (?, ?, ?, ?, ?)
                    ''', (anomaly['source_ip'], anomaly['anomaly_type'], anomaly['severity'], 
                          anomaly['description'], blocked))
                conn.commit()
            except Exception as e:
                logger.error(f"Legacy database error: {e}")
            finally:
                conn.close()
        
        return jsonify(result)
        
    except Exception as e:
        logger.error(f"Error processing request: {e}")
        return jsonify({'error': f'Processing error: {str(e)}'}), 500

@app.route('/anomaly')
@login_required
def anomaly():
    """Anomaly detection system management page"""
    stats = anomaly_detector.get_anomaly_statistics()
    return render_template('anomaly.html', stats=stats)

@app.route('/api/anomaly_stats')
@login_required
def anomaly_stats():
    """API endpoint to get anomaly statistics"""
    return jsonify(anomaly_detector.get_anomaly_statistics())

@app.route('/api/ip_anomaly_summary/<ip_address>')
@login_required
def ip_anomaly_summary(ip_address):
    """API endpoint to get anomaly summary for specific IP"""
    summary = anomaly_detector.get_ip_anomaly_summary(ip_address)
    return jsonify(summary)

@app.route('/api/update_threshold', methods=['POST'])
@login_required
def update_anomaly_threshold():
    """API endpoint to update anomaly detection thresholds"""
    data = request.get_json()
    
    if not data or 'threshold' not in data:
        return jsonify({'error': 'Missing threshold value'}), 400
    
    try:
        threshold = float(data['threshold'])
        anomaly_detector.update_threshold(threshold)
        return jsonify({'success': True, 'message': f'Threshold updated to {threshold}'})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/simulate_anomaly', methods=['POST'])
@login_required
def simulate_anomaly():
    """API endpoint to simulate various anomaly scenarios"""
    anomaly_type = request.get_json().get('anomaly_type', 'high_frequency')
    current_time = time.time()
    
    if anomaly_type == 'high_frequency':
        # Simulate high frequency requests
        source_ip = f"192.168.1.{random.randint(100, 200)}"
        anomalies = []
        for i in range(55):  # Above threshold of 50
            request_anomalies = anomaly_detector.process_request(source_ip, '/api/test', current_time + i * 0.5)
            anomalies.extend(request_anomalies)
    
    elif anomaly_type == 'burst':
        # Simulate burst requests
        source_ip = f"192.168.1.{random.randint(100, 200)}"
        anomalies = []
        for i in range(25):  # Above threshold of 20
            request_anomalies = anomaly_detector.process_request(source_ip, '/api/login', current_time + i * 0.1)
            anomalies.extend(request_anomalies)
    
    elif anomaly_type == 'unusual_time':
        # Simulate unusual time activity (assuming current time is unusual)
        source_ip = f"192.168.1.{random.randint(100, 200)}"
        anomalies = []
        for i in range(12):  # Above threshold of 10
            request_anomalies = anomaly_detector.process_request(source_ip, '/api/data', current_time + i * 60)
            anomalies.extend(request_anomalies)
    
    else:
        return jsonify({'error': 'Unknown anomaly type'}), 400
    
    return jsonify({
        'anomaly_type': anomaly_type,
        'anomalies_detected': len(anomalies),
        'anomalies': anomalies
    })

# IPS System Routes
@app.route('/ips')
@login_required
def ips():
    """IPS management page"""
    stats = ips_system.get_ips_statistics()
    return render_template('ips.html', stats=stats)

@app.route('/api/ips_stats')
@login_required
def ips_stats():
    """API endpoint to get IPS statistics"""
    return jsonify(ips_system.get_ips_statistics())

@app.route('/api/ips_block', methods=['POST'])
@login_required
def ips_block():
    """API endpoint to block an IP"""
    data = request.get_json()
    
    if not data or 'ip_address' not in data:
        return jsonify({'error': 'Missing ip_address'}), 400
    
    ip_address = data['ip_address']
    reason = data.get('reason', 'Manual block by admin')
    permanent = data.get('permanent', False)
    
    success = ips_system.block_ip(ip_address, reason, permanent)
    
    if success:
        return jsonify({'success': True, 'message': f'IP {ip_address} blocked successfully'})
    else:
        return jsonify({'error': 'Failed to block IP'}), 500

@app.route('/api/ips_unblock', methods=['POST'])
@login_required
def ips_unblock():
    """API endpoint to unblock an IP"""
    data = request.get_json()
    
    if not data or 'ip_address' not in data:
        return jsonify({'error': 'Missing ip_address'}), 400
    
    ip_address = data['ip_address']
    reason = data.get('reason', 'Manual unblock by admin')
    
    success = ips_system.unblock_ip(ip_address, reason)
    
    if success:
        return jsonify({'success': True, 'message': f'IP {ip_address} unblocked successfully'})
    else:
        return jsonify({'error': 'Failed to unblock IP'}), 500

@app.route('/api/ips_blocked_list')
@login_required
def ips_blocked_list():
    """API endpoint to get list of blocked IPs"""
    active_only = request.args.get('active_only', 'true').lower() == 'true'
    blocked_ips = ips_system.get_blocked_ips(active_only)
    return jsonify(blocked_ips)

@app.route('/api/ips_cleanup')
@login_required
def ips_cleanup():
    """API endpoint to cleanup expired blocks"""
    ips_system.cleanup_expired_blocks()
    return jsonify({'success': True, 'message': 'Expired blocks cleaned up'})

@app.route('/api/ips_config', methods=['POST'])
@login_required
def ips_config():
    """API endpoint to update IPS configuration"""
    data = request.get_json()
    
    if not data or 'key' not in data or 'value' not in data:
        return jsonify({'error': 'Missing key or value'}), 400
    
    key = data['key']
    value = data['value']
    
    ips_system.update_config(key, value)
    return jsonify({'success': True, 'message': f'Configuration updated: {key} = {value}'})

@app.route('/api/ips_iptables_enable', methods=['POST'])
@login_required
def ips_iptables_enable():
    """API endpoint to enable iptables blocking"""
    simulation_mode = request.get_json().get('simulation_mode', True)
    ips_system.enable_iptables_blocking(simulation_mode)
    return jsonify({'success': True, 'message': f'iptables blocking enabled in {"simulation" if simulation_mode else "actual"} mode'})

@app.route('/api/ips_iptables_disable', methods=['POST'])
@login_required
def ips_iptables_disable():
    """API endpoint to disable iptables blocking"""
    ips_system.disable_iptables_blocking()
    return jsonify({'success': True, 'message': 'iptables blocking disabled'})

# Logging System API Endpoints
@app.route('/api/logs/add', methods=['POST'])
@login_required
def add_log():
    """API endpoint to add a new log entry"""
    data = request.get_json()
    
    if not data or 'ip_address' not in data or 'attack_type' not in data:
        return jsonify({'error': 'Missing required fields: ip_address, attack_type'}), 400
    
    success = logging_system.add_log(
        ip_address=data['ip_address'],
        attack_type=data['attack_type'],
        severity=data.get('severity', 'medium'),
        description=data.get('description'),
        source_module=data.get('source_module'),
        blocked=data.get('blocked', False),
        raw_data=data.get('raw_data')
    )
    
    if success:
        return jsonify({'success': True, 'message': 'Log entry added successfully'}), 201
    else:
        return jsonify({'error': 'Failed to add log entry'}), 500

@app.route('/api/logs')
@login_required
def get_logs():
    """API endpoint to retrieve log entries"""
    limit = int(request.args.get('limit', 100))
    offset = int(request.args.get('offset', 0))
    start_date = request.args.get('start_date')
    end_date = request.args.get('end_date')
    severity = request.args.get('severity')
    blocked = request.args.get('blocked')
    
    if blocked is not None:
        blocked = blocked.lower() == 'true'
    
    logs = logging_system.get_logs(
        limit=limit,
        offset=offset,
        start_date=start_date,
        end_date=end_date,
        severity=severity,
        blocked=blocked
    )
    
    return jsonify({
        'logs': logs,
        'total': len(logs),
        'limit': limit,
        'offset': offset
    })

@app.route('/api/logs/filter/<attack_type>')
@login_required
def filter_logs_by_type(attack_type):
    """API endpoint to filter logs by attack type"""
    limit = int(request.args.get('limit', 100))
    start_date = request.args.get('start_date')
    end_date = request.args.get('end_date')
    
    logs = logging_system.filter_logs_by_type(
        attack_type=attack_type,
        limit=limit,
        start_date=start_date,
        end_date=end_date
    )
    
    return jsonify({
        'logs': logs,
        'total': len(logs),
        'attack_type': attack_type
    })

@app.route('/api/logs/statistics')
@login_required
def log_statistics():
    """API endpoint to get log statistics"""
    stats = logging_system.get_log_statistics()
    return jsonify(stats)

@app.route('/api/logs/ip/<ip_address>')
@login_required
def get_logs_by_ip(ip_address):
    """API endpoint to get logs for specific IP"""
    limit = int(request.args.get('limit', 50))
    logs = logging_system.get_logs_by_ip(ip_address, limit)
    
    return jsonify({
        'logs': logs,
        'total': len(logs),
        'ip_address': ip_address
    })

@app.route('/api/logs/export', methods=['POST'])
@login_required
def export_logs():
    """API endpoint to export logs to JSON"""
    data = request.get_json() or {}
    start_date = data.get('start_date')
    end_date = data.get('end_date')
    
    try:
        export_file = logging_system.export_logs_to_json(
            start_date=start_date,
            end_date=end_date
        )
        
        return jsonify({
            'success': True,
            'message': 'Logs exported successfully',
            'file': export_file
        })
    except Exception as e:
        return jsonify({'error': f'Export failed: {str(e)}'}), 500

@app.route('/api/logs/cleanup', methods=['POST'])
@login_required
def cleanup_logs():
    """API endpoint to cleanup old logs"""
    data = request.get_json()
    days = data.get('days', 30) if data else 30
    
    try:
        deleted_count = logging_system.cleanup_old_logs(days)
        return jsonify({
            'success': True,
            'message': f'Cleaned up {deleted_count} old log entries',
            'deleted_count': deleted_count
        })
    except Exception as e:
        return jsonify({'error': f'Cleanup failed: {str(e)}'}), 500

# Detection Threshold Management API Endpoints
@app.route('/api/thresholds')
@login_required
def get_thresholds():
    """API endpoint to get all detection thresholds"""
    try:
        conn = get_db_connection()
        thresholds = conn.execute('''
            SELECT threshold_name, threshold_value, threshold_type, description, updated_at, updated_by
            FROM detection_thresholds
            ORDER BY threshold_name
        ''').fetchall()
        conn.close()
        
        threshold_list = []
        for threshold in thresholds:
            threshold_list.append({
                'name': threshold['threshold_name'],
                'value': threshold['threshold_value'],
                'type': threshold['threshold_type'],
                'description': threshold['description'],
                'updated_at': threshold['updated_at'],
                'updated_by': threshold['updated_by']
            })
        
        return jsonify({
            'thresholds': threshold_list,
            'total': len(threshold_list)
        })
    except Exception as e:
        logger.error(f"Error getting thresholds: {e}")
        return jsonify({'error': f'Failed to get thresholds: {str(e)}'}), 500

@app.route('/api/thresholds/<threshold_name>', methods=['PUT'])
@login_required
def update_threshold(threshold_name):
    """API endpoint to update a specific threshold"""
    data = request.get_json()
    
    if not data or 'value' not in data:
        return jsonify({'error': 'Missing required field: value'}), 400
    
    try:
        new_value = float(data['value'])
        updated_by = session.get('username', 'unknown')
        
        conn = get_db_connection()
        cursor = conn.cursor()
        
        # Check if threshold exists
        cursor.execute('SELECT COUNT(*) FROM detection_thresholds WHERE threshold_name = ?', (threshold_name,))
        if cursor.fetchone()[0] == 0:
            conn.close()
            return jsonify({'error': f'Threshold {threshold_name} not found'}), 404
        
        # Update threshold
        cursor.execute('''
            UPDATE detection_thresholds 
            SET threshold_value = ?, updated_at = CURRENT_TIMESTAMP, updated_by = ?
            WHERE threshold_name = ?
        ''', (new_value, updated_by, threshold_name))
        
        conn.commit()
        conn.close()
        
        logger.info(f"Threshold {threshold_name} updated to {new_value} by {updated_by}")
        
        return jsonify({
            'success': True,
            'message': f'Threshold {threshold_name} updated to {new_value}',
            'threshold_name': threshold_name,
            'new_value': new_value,
            'updated_by': updated_by
        })
    except ValueError:
        return jsonify({'error': 'Invalid value: must be a number'}), 400
    except Exception as e:
        logger.error(f"Error updating threshold: {e}")
        return jsonify({'error': f'Failed to update threshold: {str(e)}'}), 500

@app.route('/api/thresholds/reset', methods=['POST'])
@login_required
def reset_thresholds():
    """API endpoint to reset thresholds to default values"""
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        default_thresholds = {
            'port_scan_threshold': 5.0,
            'brute_force_threshold': 3.0,
            'dos_request_threshold': 50.0,
            'anomaly_score_threshold': 0.7,
            'auto_block_threshold': 0.8
        }
        
        updated_by = session.get('username', 'unknown')
        updated_count = 0
        
        for name, value in default_thresholds.items():
            cursor.execute('''
                UPDATE detection_thresholds 
                SET threshold_value = ?, updated_at = CURRENT_TIMESTAMP, updated_by = ?
                WHERE threshold_name = ?
            ''', (value, updated_by, name))
            if cursor.rowcount > 0:
                updated_count += 1
        
        conn.commit()
        conn.close()
        
        logger.info(f"Thresholds reset to defaults by {updated_by}")
        
        return jsonify({
            'success': True,
            'message': f'Reset {updated_count} thresholds to default values',
            'updated_count': updated_count,
            'updated_by': updated_by
        })
    except Exception as e:
        logger.error(f"Error resetting thresholds: {e}")
        return jsonify({'error': f'Failed to reset thresholds: {str(e)}'}), 500

# Manual IP Management API Endpoints
@app.route('/api/ip/block', methods=['POST'])
@login_required
def manual_block_ip():
    """API endpoint to manually block an IP"""
    data = request.get_json()
    
    if not data or 'ip_address' not in data:
        return jsonify({'error': 'Missing required field: ip_address'}), 400
    
    ip_address = data['ip_address']
    reason = data.get('reason', 'Manual block by admin')
    blocked_by = session.get('username', 'unknown')
    
    try:
        # Check if IP is already blocked
        conn = get_db_connection()
        cursor = conn.cursor()
        
        cursor.execute('SELECT COUNT(*) FROM blocked_ips WHERE ip_address = ?', (ip_address,))
        if cursor.fetchone()[0] > 0:
            conn.close()
            return jsonify({'error': f'IP {ip_address} is already blocked'}), 400
        
        # Block the IP
        cursor.execute('''
            INSERT INTO blocked_ips 
            (ip_address, reason, permanent, blocked_at)
            VALUES (?, ?, TRUE, CURRENT_TIMESTAMP)
        ''', (ip_address, f"{reason} (by {blocked_by})"))
        
        conn.commit()
        conn.close()
        
        # Also add to IPS system
        ips_system.manual_block(ip_address, f"Manual block by {blocked_by}: {reason}")
        
        logger.info(f"IP {ip_address} manually blocked by {blocked_by}")
        
        return jsonify({
            'success': True,
            'message': f'IP {ip_address} has been blocked',
            'ip_address': ip_address,
            'reason': reason,
            'blocked_by': blocked_by
        })
    except Exception as e:
        logger.error(f"Error blocking IP: {e}")
        return jsonify({'error': f'Failed to block IP: {str(e)}'}), 500

@app.route('/api/ip/unblock', methods=['POST'])
@login_required
def manual_unblock_ip():
    """API endpoint to manually unblock an IP"""
    data = request.get_json()
    
    if not data or 'ip_address' not in data:
        return jsonify({'error': 'Missing required field: ip_address'}), 400
    
    ip_address = data['ip_address']
    reason = data.get('reason', 'Manual unblock by admin')
    unblocked_by = session.get('username', 'unknown')
    
    try:
        # Check if IP is blocked
        conn = get_db_connection()
        cursor = conn.cursor()
        
        cursor.execute('SELECT COUNT(*) FROM blocked_ips WHERE ip_address = ?', (ip_address,))
        if cursor.fetchone()[0] == 0:
            conn.close()
            return jsonify({'error': f'IP {ip_address} is not currently blocked'}), 400
        
        # Unblock the IP (delete from database)
        cursor.execute('DELETE FROM blocked_ips WHERE ip_address = ?', (ip_address,))
        
        conn.commit()
        conn.close()
        
        # Also remove from IPS system
        ips_system.manual_unblock(ip_address)
        
        logger.info(f"IP {ip_address} manually unblocked by {unblocked_by}")
        
        return jsonify({
            'success': True,
            'message': f'IP {ip_address} has been unblocked',
            'ip_address': ip_address,
            'reason': reason,
            'unblocked_by': unblocked_by
        })
    except Exception as e:
        logger.error(f"Error unblocking IP: {e}")
        return jsonify({'error': f'Failed to unblock IP: {str(e)}'}), 500

# Event Processor API Endpoints
@app.route('/api/event_processor/process_custom', methods=['POST'])
@login_required
def process_custom_event():
    """API endpoint to process custom security events"""
    data = request.get_json()
    
    if not data:
        return jsonify({'error': 'No event data provided'}), 400
    
    try:
        result = event_processor.process_custom_event(data)
        return jsonify(result)
    except Exception as e:
        logger.error(f"Error processing custom event: {e}")
        return jsonify({'error': f'Processing error: {str(e)}'}), 500

@app.route('/api/event_processor/alerts')
@login_required
def get_dashboard_alerts():
    """API endpoint to get recent dashboard alerts"""
    limit = int(request.args.get('limit', 50))
    
    try:
        alerts = event_processor.get_dashboard_alerts(limit)
        return jsonify({
            'alerts': alerts,
            'total': len(alerts),
            'limit': limit
        })
    except Exception as e:
        logger.error(f"Error getting dashboard alerts: {e}")
        return jsonify({'error': f'Error retrieving alerts: {str(e)}'}), 500

@app.route('/api/event_processor/statistics')
@login_required
def get_event_processor_stats():
    """API endpoint to get comprehensive event processor statistics"""
    try:
        stats = event_processor.get_processing_statistics()
        return jsonify(stats)
    except Exception as e:
        logger.error(f"Error getting event processor statistics: {e}")
        return jsonify({'error': f'Error retrieving statistics: {str(e)}'}), 500

@app.route('/api/event_processor/ip/<ip_address>')
@login_required
def get_ip_events(ip_address):
    """API endpoint to get recent events for specific IP"""
    limit = int(request.args.get('limit', 20))
    
    try:
        events = event_processor.get_recent_events_by_ip(ip_address, limit)
        return jsonify({
            'events': events,
            'total': len(events),
            'ip_address': ip_address
        })
    except Exception as e:
        logger.error(f"Error getting IP events: {e}")
        return jsonify({'error': f'Error retrieving IP events: {str(e)}'}), 500

@app.route('/api/event_processor/clear_alerts', methods=['POST'])
@login_required
def clear_dashboard_alerts():
    """API endpoint to clear dashboard alert queue"""
    try:
        event_processor.clear_dashboard_queue()
        return jsonify({
            'success': True,
            'message': 'Dashboard alert queue cleared'
        })
    except Exception as e:
        logger.error(f"Error clearing dashboard alerts: {e}")
        return jsonify({'error': f'Error clearing alerts: {str(e)}'}), 500

# Traffic Simulation API Endpoints
@app.route('/api/simulate_traffic', methods=['POST'])
@login_required
def simulate_traffic():
    """API endpoint to simulate incoming traffic for testing"""
    data = request.get_json()
    
    if not data or 'traffic_type' not in data:
        return jsonify({'error': 'Missing required field: traffic_type'}), 400
    
    traffic_type = data['traffic_type']
    count = data.get('count', 10)
    
    try:
        if traffic_type == 'mixed':
            results = simulate_mixed_traffic(count)
        elif traffic_type == 'attack_focused':
            results = simulate_attack_focused_traffic(count)
        elif traffic_type == 'normal':
            results = simulate_normal_traffic(count)
        else:
            return jsonify({'error': f'Unknown traffic type: {traffic_type}'}), 400
        
        return jsonify({
            'success': True,
            'traffic_type': traffic_type,
            'events_processed': len(results),
            'results': results
        })
    except Exception as e:
        logger.error(f"Error simulating traffic: {e}")
        return jsonify({'error': f'Traffic simulation error: {str(e)}'}), 500

def simulate_mixed_traffic(count):
    """Simulate mixed traffic with both normal and attack patterns"""
    results = []
    
    for i in range(count):
        # Randomly choose between packet and request events
        if random.random() < 0.5:
            # Simulate packet event
            source_ip = f"192.168.1.{random.randint(100, 200)}"
            dest_port = random.choice([22, 80, 443, 3389, 1433, 21, 25])
            
            result = event_processor.process_packet_event(source_ip, dest_port)
            results.append(result)
        else:
            # Simulate request event
            source_ip = f"10.0.0.{random.randint(50, 150)}"
            endpoint = random.choice(['/api/login', '/admin', '/api/data', '/dashboard', '/health'])
            
            result = event_processor.process_request_event(source_ip, endpoint)
            results.append(result)
    
    return results

def simulate_attack_focused_traffic(count):
    """Simulate traffic focused on attack patterns"""
    results = []
    
    # Attack patterns more likely to trigger detection
    attack_ips = ['192.168.1.100', '10.0.0.50', '172.16.0.25', '203.0.113.10']
    attack_ports = [22, 21, 23, 25, 53, 80, 110, 143, 443, 993, 995]
    attack_endpoints = ['/admin', '/api/secret', '/login', '/wp-admin', '/phpmyadmin']
    
    for i in range(count):
        if random.random() < 0.7:
            # High chance of attack pattern
            source_ip = random.choice(attack_ips)
            
            if random.random() < 0.5:
                # Port scan pattern
                dest_port = random.choice(attack_ports)
                result = event_processor.process_packet_event(source_ip, dest_port)
            else:
                # Suspicious request pattern
                endpoint = random.choice(attack_endpoints)
                result = event_processor.process_request_event(source_ip, endpoint)
        else:
            # Some normal traffic
            source_ip = f"192.168.1.{random.randint(200, 250)}"
            dest_port = random.choice([80, 443])
            result = event_processor.process_packet_event(source_ip, dest_port)
        
        results.append(result)
    
    return results

def simulate_normal_traffic(count):
    """Simulate normal traffic patterns"""
    results = []
    
    normal_ports = [80, 443, 8080, 8443]
    normal_endpoints = ['/home', '/about', '/contact', '/products', '/services']
    
    for i in range(count):
        source_ip = f"192.168.1.{random.randint(1, 50)}"
        
        if random.random() < 0.6:
            # Normal web traffic
            dest_port = random.choice(normal_ports)
            result = event_processor.process_packet_event(source_ip, dest_port)
        else:
            # Normal API requests
            endpoint = random.choice(normal_endpoints)
            result = event_processor.process_request_event(source_ip, endpoint)
        
        results.append(result)
    
    return results

if __name__ == '__main__':
    # Initialize database on startup
    init_database()
    
    # Run Flask application
    app.run(debug=True, host='0.0.0.0', port=5000)
