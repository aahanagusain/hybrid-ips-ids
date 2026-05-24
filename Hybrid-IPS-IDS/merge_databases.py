#!/usr/bin/env python3
"""
Database consolidation script for IDS/IPS system
Merges multiple database files into a single unified database
"""

import sqlite3
import os
import shutil
from datetime import datetime

def merge_databases():
    """Merge all database files into a single unified database"""
    
    print("🔄 Starting database consolidation...")
    
    # Define database files
    db_files = {
        'main': 'database/ids_ips.db',
        'logs': 'database/ids_ips_logs.db',
        'ips': 'database/ips.db'
    }
    
    # Create unified database
    unified_db = 'database/ids_ips_unified.db'
    
    # Remove if exists
    if os.path.exists(unified_db):
        os.remove(unified_db)
        print(f"   Removed existing {unified_db}")
    
    # Create new unified database
    unified_conn = sqlite3.connect(unified_db)
    unified_cursor = unified_conn.cursor()
    
    try:
        # Process main database
        if os.path.exists(db_files['main']):
            print(f"   Processing {db_files['main']}...")
            main_conn = sqlite3.connect(db_files['main'])
            main_cursor = main_conn.cursor()
            
            # Get all tables
            main_cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
            tables = main_cursor.fetchall()
            
            for table_name, in tables:
                # Skip if already processed
                unified_cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name=?", (table_name,))
                if unified_cursor.fetchone():
                    continue
                
                # Get schema and data
                main_cursor.execute(f"SELECT sql FROM sqlite_master WHERE type='table' AND name='{table_name}'")
                schema = main_cursor.fetchone()
                
                if schema and schema[0]:
                    # Create table
                    unified_cursor.execute(schema[0])
                    
                    # Get data
                    main_cursor.execute(f"SELECT * FROM {table_name}")
                    rows = main_cursor.fetchall()
                    
                    if rows:
                        # Get column names
                        columns = [desc[0] for desc in main_cursor.description]
                        placeholders = ', '.join(['?'] * len(columns))
                        
                        # Insert data
                        for row in rows:
                            unified_cursor.execute(f"INSERT INTO {table_name} VALUES ({placeholders})", row)
                        
                        print(f"     ✅ Migrated {len(rows)} rows from {table_name}")
            
            main_conn.close()
        
        # Add logging tables if not present
        unified_cursor.execute('''
        CREATE TABLE IF NOT EXISTS security_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            ip_address TEXT NOT NULL,
            attack_type TEXT NOT NULL,
            severity TEXT DEFAULT 'medium',
            description TEXT,
            source_module TEXT,
            blocked BOOLEAN DEFAULT FALSE,
            raw_data TEXT
        )
        ''')
        
        unified_cursor.execute('''
        CREATE TABLE IF NOT EXISTS log_backups (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            log_content TEXT,
            log_type TEXT
        )
        ''')
        
        # Migrate data from logs database if exists
        if os.path.exists(db_files['logs']):
            print(f"   Processing {db_files['logs']}...")
            logs_conn = sqlite3.connect(db_files['logs'])
            logs_cursor = logs_conn.cursor()
            
            try:
                # Get logs data
                logs_cursor.execute("SELECT * FROM security_logs")
                log_rows = logs_cursor.fetchall()
                
                if log_rows:
                    # Get column names
                    columns = [desc[0] for desc in logs_cursor.description]
                    placeholders = ', '.join(['?'] * len(columns))
                    
                    # Insert into unified database
                    for row in log_rows:
                        unified_cursor.execute(f"INSERT INTO security_logs VALUES ({placeholders})", row)
                    
                    print(f"     ✅ Migrated {len(log_rows)} log entries")
                
            except sqlite3.Error as e:
                print(f"     ⚠️  Could not migrate logs: {e}")
            
            logs_conn.close()
        
        # Add IPS configuration table if not present
        unified_cursor.execute('''
        CREATE TABLE IF NOT EXISTS ips_config (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            config_key TEXT UNIQUE NOT NULL,
            config_value TEXT,
            updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
        )
        ''')
        
        # Commit changes
        unified_conn.commit()
        
        print(f"✅ Database consolidation completed!")
        print(f"   Created unified database: {unified_db}")
        
        # Get statistics
        unified_cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
        tables = unified_cursor.fetchall()
        
        print(f"   Total tables: {len(tables)}")
        for table_name, in tables:
            unified_cursor.execute(f"SELECT COUNT(*) FROM {table_name}")
            count = unified_cursor.fetchone()[0]
            print(f"     {table_name}: {count} records")
        
        return True
        
    except Exception as e:
        print(f"❌ Database consolidation failed: {e}")
        return False
    finally:
        unified_conn.close()

def update_app_for_unified_db():
    """Update app.py to use unified database"""
    
    print("\n🔄 Updating app.py for unified database...")
    
    try:
        # Read current app.py
        with open('app.py', 'r') as f:
            content = f.read()
        
        # Update database path
        old_db_line = "DATABASE = 'database/ids_ips.db'"
        new_db_line = "DATABASE = 'database/ids_ips_unified.db'"
        
        if old_db_line in content:
            content = content.replace(old_db_line, new_db_line)
            
            # Write back
            with open('app.py', 'w') as f:
                f.write(content)
            
            print("   ✅ Updated app.py to use unified database")
            return True
        else:
            print("   ⚠️  Database path not found in app.py")
            return False
            
    except Exception as e:
        print(f"   ❌ Failed to update app.py: {e}")
        return False

def cleanup_old_databases():
    """Clean up old database files"""
    
    print("\n🧹 Cleaning up old database files...")
    
    old_files = [
        'database/ids_ips.db',
        'database/ids_ips_logs.db', 
        'database/ips.db'
    ]
    
    removed_count = 0
    for old_file in old_files:
        if os.path.exists(old_file):
            try:
                os.remove(old_file)
                print(f"   ✅ Removed {old_file}")
                removed_count += 1
            except Exception as e:
                print(f"   ❌ Failed to remove {old_file}: {e}")
        else:
            print(f"   ⚠️  {old_file} not found")
    
    print(f"   Removed {removed_count} old database files")
    return removed_count > 0

if __name__ == "__main__":
    print("IDS/IPS Database Consolidation Tool")
    print("="*40)
    
    # Step 1: Merge databases
    if merge_databases():
        # Step 2: Update app.py
        if update_app_for_unified_db():
            # Step 3: Clean up old files
            cleanup_old_databases()
            
            print("\n🎉 Database consolidation completed successfully!")
            print("\nNext steps:")
            print("1. Restart the Flask application")
            print("2. Test the system with the unified database")
            print("3. Verify all functionality works correctly")
        else:
            print("\n⚠️  Database merged but app.py update failed")
            print("Please manually update the DATABASE path in app.py")
    else:
        print("\n❌ Database consolidation failed")
        print("Please check the error messages above")
