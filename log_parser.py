"""
Log Parser Module for VibeSec AI Log Assistant

This module handles log ingestion and parsing from various sources.
Supports auth.log format and JSON logs.
"""

import re
import json
import pandas as pd
from datetime import datetime
from typing import List, Dict, Optional
import os


class LogParser:
    """Handles parsing of different log formats."""
    
    def __init__(self):
        self.auth_log_pattern = re.compile(
            r'(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+'
            r'(?P<hostname>\S+)\s+'
            r'sshd\[(?P<pid>\d+)\]:\s+'
            r'(?P<message>.*)'
        )
        
        self.ip_pattern = re.compile(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b')
        
    def parse_auth_log(self, log_file_path: str) -> pd.DataFrame:
        """
        Parse auth.log file and extract relevant information.
        
        Args:
            log_file_path: Path to the auth.log file
            
        Returns:
            DataFrame with parsed log entries
        """
        entries = []
        
        try:
            with open(log_file_path, 'r') as file:
                for line_num, line in enumerate(file, 1):
                    line = line.strip()
                    if not line:
                        continue
                        
                    parsed_entry = self._parse_auth_log_line(line, line_num)
                    if parsed_entry:
                        entries.append(parsed_entry)
                        
        except FileNotFoundError:
            print(f"Warning: Log file {log_file_path} not found.")
            return pd.DataFrame()
        except Exception as e:
            print(f"Error reading log file: {e}")
            return pd.DataFrame()
            
        return pd.DataFrame(entries)
    
    def _parse_auth_log_line(self, line: str, line_num: int) -> Optional[Dict]:
        """Parse a single auth.log line."""
        match = self.auth_log_pattern.match(line)
        if not match:
            return None
            
        timestamp_str = match.group('timestamp')
        hostname = match.group('hostname')
        pid = match.group('pid')
        message = match.group('message')
        
        # Extract IP address
        ip_match = self.ip_pattern.search(message)
        ip_address = ip_match.group() if ip_match else None
        
        # Determine login status
        status = self._determine_login_status(message)
        
        # Parse timestamp (assuming current year)
        try:
            current_year = datetime.now().year
            timestamp_str_with_year = f"{current_year} {timestamp_str}"
            timestamp = datetime.strptime(timestamp_str_with_year, "%Y %b %d %H:%M:%S")
        except ValueError:
            timestamp = datetime.now()
            
        return {
            'line_number': line_num,
            'timestamp': timestamp,
            'hostname': hostname,
            'pid': pid,
            'ip_address': ip_address,
            'status': status,
            'message': message,
            'raw_line': line
        }
    
    def _determine_login_status(self, message: str) -> str:
        """Determine login status from message content."""
        message_lower = message.lower()
        
        if 'failed password' in message_lower or 'authentication failure' in message_lower:
            return 'failed'
        elif 'accepted password' in message_lower or 'accepted publickey' in message_lower:
            return 'success'
        elif 'invalid user' in message_lower:
            return 'invalid_user'
        elif 'connection closed' in message_lower:
            return 'disconnected'
        else:
            return 'other'
    
    def parse_json_logs(self, log_file_path: str) -> pd.DataFrame:
        """
        Parse JSON log file.
        
        Args:
            log_file_path: Path to the JSON log file
            
        Returns:
            DataFrame with parsed log entries
        """
        entries = []
        
        try:
            with open(log_file_path, 'r') as file:
                for line_num, line in enumerate(file, 1):
                    line = line.strip()
                    if not line:
                        continue
                        
                    try:
                        log_entry = json.loads(line)
                        parsed_entry = self._parse_json_log_entry(log_entry, line_num)
                        if parsed_entry:
                            entries.append(parsed_entry)
                    except json.JSONDecodeError:
                        continue
                        
        except FileNotFoundError:
            print(f"Warning: Log file {log_file_path} not found.")
            return pd.DataFrame()
        except Exception as e:
            print(f"Error reading JSON log file: {e}")
            return pd.DataFrame()
            
        return pd.DataFrame(entries)
    
    def _parse_json_log_entry(self, log_entry: Dict, line_num: int) -> Optional[Dict]:
        """Parse a single JSON log entry."""
        # Extract common fields with fallbacks
        timestamp_str = log_entry.get('timestamp', log_entry.get('time', ''))
        ip_address = log_entry.get('ip', log_entry.get('ip_address', log_entry.get('source_ip')))
        status = log_entry.get('status', log_entry.get('result', 'unknown'))
        message = log_entry.get('message', log_entry.get('log', str(log_entry)))
        
        # Parse timestamp
        try:
            if timestamp_str:
                # Try different timestamp formats
                for fmt in ['%Y-%m-%d %H:%M:%S', '%Y-%m-%dT%H:%M:%S', '%Y-%m-%d %H:%M:%S.%f']:
                    try:
                        timestamp = datetime.strptime(timestamp_str, fmt)
                        break
                    except ValueError:
                        continue
                else:
                    timestamp = datetime.now()
            else:
                timestamp = datetime.now()
        except Exception:
            timestamp = datetime.now()
            
        return {
            'line_number': line_num,
            'timestamp': timestamp,
            'hostname': log_entry.get('hostname', 'unknown'),
            'pid': log_entry.get('pid', ''),
            'ip_address': ip_address,
            'status': status,
            'message': message,
            'raw_line': json.dumps(log_entry)
        }
    
    def load_logs(self, log_file_path: str) -> pd.DataFrame:
        """
        Load logs from file, automatically detecting format.
        
        Args:
            log_file_path: Path to the log file
            
        Returns:
            DataFrame with parsed log entries
        """
        if not os.path.exists(log_file_path):
            print(f"Log file {log_file_path} does not exist.")
            return pd.DataFrame()
            
        # Try to detect file format
        with open(log_file_path, 'r') as file:
            first_line = file.readline().strip()
            
        # Check if it's JSON
        try:
            json.loads(first_line)
            return self.parse_json_logs(log_file_path)
        except json.JSONDecodeError:
            # Assume it's auth.log format
            return self.parse_auth_log(log_file_path)


def create_sample_logs() -> str:
    """Create sample log entries for testing."""
    sample_logs = [
        "Dec 15 10:30:15 server sshd[1234]: Accepted password for user from 192.168.1.100 port 22 ssh2",
        "Dec 15 10:30:20 server sshd[1235]: Failed password for root from 10.0.0.50 port 22 ssh2",
        "Dec 15 10:30:25 server sshd[1236]: Failed password for admin from 10.0.0.50 port 22 ssh2",
        "Dec 15 10:30:30 server sshd[1237]: Failed password for root from 10.0.0.50 port 22 ssh2",
        "Dec 15 10:30:35 server sshd[1238]: Failed password for admin from 10.0.0.50 port 22 ssh2",
        "Dec 15 10:30:40 server sshd[1239]: Failed password for root from 10.0.0.50 port 22 ssh2",
        "Dec 15 10:30:45 server sshd[1240]: Accepted password for user from 192.168.1.101 port 22 ssh2",
        "Dec 15 10:31:00 server sshd[1241]: Invalid user hacker from 203.0.113.1 port 22 ssh2",
        "Dec 15 10:31:05 server sshd[1242]: Failed password for invalid user hacker from 203.0.113.1 port 22 ssh2",
        "Dec 15 10:31:10 server sshd[1243]: Failed password for invalid user hacker from 203.0.113.1 port 22 ssh2",
        "Dec 15 10:31:15 server sshd[1244]: Failed password for invalid user hacker from 203.0.113.1 port 22 ssh2",
        "Dec 15 10:31:20 server sshd[1245]: Failed password for invalid user hacker from 203.0.113.1 port 22 ssh2",
        "Dec 15 10:31:25 server sshd[1246]: Failed password for invalid user hacker from 203.0.113.1 port 22 ssh2",
        "Dec 15 10:31:30 server sshd[1247]: Accepted publickey for user from 192.168.1.102 port 22 ssh2",
        "Dec 15 10:32:00 server sshd[1248]: Connection closed by 10.0.0.50 port 22 [preauth]",
        "Dec 15 10:32:15 server sshd[1249]: Accepted password for user from 192.168.1.103 port 22 ssh2",
        "Dec 15 10:32:30 server sshd[1250]: Failed password for root from 172.16.0.10 port 22 ssh2",
        "Dec 15 10:32:35 server sshd[1251]: Failed password for root from 172.16.0.10 port 22 ssh2",
        "Dec 15 10:32:40 server sshd[1252]: Failed password for root from 172.16.0.10 port 22 ssh2",
        "Dec 15 10:32:45 server sshd[1253]: Accepted password for user from 192.168.1.104 port 22 ssh2"
    ]
    
    return '\n'.join(sample_logs)


if __name__ == "__main__":
    # Test the parser
    parser = LogParser()
    
    # Create sample logs directory and file
    os.makedirs("sample_logs", exist_ok=True)
    sample_log_content = create_sample_logs()
    
    with open("sample_logs/auth.log", "w") as f:
        f.write(sample_log_content)
    
    print("Sample log file created at sample_logs/auth.log")
    
    # Test parsing
    df = parser.load_logs("sample_logs/auth.log")
    print(f"Parsed {len(df)} log entries")
    print("\nFirst few entries:")
    print(df.head())
