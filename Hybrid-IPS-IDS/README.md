# Hybrid IDS/IPS System

A comprehensive Flask-based Intrusion Detection and Prevention System for monitoring and blocking malicious network activities.

## Features

- **Real-time Dashboard**: Monitor security status with live statistics
- **Attack Logging**: Comprehensive logging of security events with filtering
- **IP Blocking**: Manual and automatic IP blocking capabilities
- **User Authentication**: Secure admin login system
- **Clean UI**: Modern, responsive interface using Bootstrap
- **SQLite Database**: Lightweight database for logs and blocked IPs
- **API Endpoints**: RESTful API for external integration

## Project Structure

```
Hybrid-IPS-IDS/
├── app.py                 # Main Flask application
├── requirements.txt        # Python dependencies
├── README.md             # Project documentation
├── templates/            # HTML templates
│   ├── base.html        # Base template with navigation
│   ├── login.html       # Login page
│   ├── dashboard.html   # Main dashboard
│   ├── logs.html        # Attack logs view
│   └── blocked.html     # Blocked IPs management
├── static/              # Static assets
│   ├── css/
│   │   └── style.css    # Custom CSS styling
│   └── js/
│       └── script.js    # Custom JavaScript
├── database/            # SQLite database files
└── logs/               # Application logs
```

## Installation

1. **Clone or download the project** to your local machine

2. **Install Python dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

3. **Run the application**:
   ```bash
   python app.py
   ```

4. **Access the application**:
   Open your web browser and navigate to `http://localhost:5000`

## Default Login

- **Username**: `admin`
- **Password**: `admin123`

⚠️ **Important**: Change the default credentials in production by updating the `app.py` file or adding a new admin user through the database.

## Usage

### Dashboard
- View real-time security statistics
- Monitor recent attacks
- Check attack type distribution
- Quick access to all features

### Attack Logs
- View all detected security threats
- Filter by attack type and severity
- Sort by timestamp
- Export logs (CSV format)

### Blocked IPs
- Manually block suspicious IP addresses
- View all currently blocked IPs
- Set permanent or temporary blocks
- Unblock IPs when necessary

### API Integration

The system provides RESTful API endpoints for external integration:

#### Log an Attack
```http
POST /api/log_attack
Content-Type: application/json

{
    "source_ip": "192.168.1.100",
    "attack_type": "SQL Injection",
    "severity": "high",
    "description": "Attempted SQL injection attack"
}
```

#### Check IP Status
```http
GET /api/check-ip/{ip_address}
```

## Database Schema

### Attack Logs Table
- `id`: Primary key
- `timestamp`: Attack detection time
- `source_ip`: Attacker's IP address
- `attack_type`: Type of attack (SQL Injection, XSS, etc.)
- `severity`: Attack severity (low, medium, high)
- `description`: Additional details
- `blocked`: Whether the attack was blocked

### Blocked IPs Table
- `id`: Primary key
- `ip_address`: Blocked IP address
- `blocked_at`: When the IP was blocked
- `reason`: Reason for blocking
- `permanent`: Whether the block is permanent

### Admin Users Table
- `id`: Primary key
- `username`: Admin username
- `password_hash`: Hashed password
- `created_at`: Account creation time

## Security Features

- **Password Hashing**: Admin passwords are hashed using SHA-256
- **Session Management**: Secure session handling
- **SQL Injection Protection**: Parameterized queries
- **Input Validation**: IP address format validation
- **CSRF Protection**: Built-in Flask CSRF protection

## Customization

### Adding New Attack Types
Modify the database schema and update the logging logic in `app.py` to support new attack types.

### Custom Styling
Edit `static/css/style.css` to customize the appearance.

### Additional Features
- Email notifications for high-severity attacks
- Integration with external security tools
- Advanced analytics and reporting
- Machine learning-based threat detection

## Production Deployment

For production deployment:

1. **Change the secret key** in `app.py`
2. **Use a production-grade database** (PostgreSQL, MySQL)
3. **Implement proper logging** (file-based, log rotation)
4. **Set up HTTPS** with SSL certificates
5. **Configure firewall rules**
6. **Regular security updates**

## Troubleshooting

### Database Issues
- Ensure the `database/` directory exists and is writable
- Check SQLite file permissions

### Login Problems
- Verify the admin user exists in the database
- Check password hashing

### Performance Issues
- Regularly clean old logs from the database
- Implement database indexing for large datasets

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Test thoroughly
5. Submit a pull request

## License

This project is for educational and demonstration purposes. Use at your own risk.

## Support

For issues and questions:
- Check the troubleshooting section
- Review the code comments
- Test with the provided examples

---

**Disclaimer**: This is a demonstration project. For production environments, ensure proper security hardening, regular updates, and professional security audits.
