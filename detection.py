"""
Detection Module for VibeSec AI Log Assistant

This module handles rule-based detection and anomaly detection using Isolation Forest.
"""

import pandas as pd
import numpy as np
from datetime import datetime, timedelta
from typing import List, Dict, Tuple
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
import warnings
warnings.filterwarnings('ignore')


class SecurityDetector:
    """Handles security detection using rules and anomaly detection."""
    
    def __init__(self):
        self.alerts = []
        self.anomaly_model = None
        self.scaler = StandardScaler()
        
    def detect_rule_based_threats(self, df: pd.DataFrame) -> List[Dict]:
        """
        Apply rule-based detection to identify security threats.
        
        Args:
            df: DataFrame with log entries
            
        Returns:
            List of detected alerts
        """
        alerts = []
        
        if df.empty:
            return alerts
            
        # Rule 1: Multiple failed logins from same IP
        alerts.extend(self._detect_brute_force_attempts(df))
        
        # Rule 2: Invalid user attempts
        alerts.extend(self._detect_invalid_user_attempts(df))
        
        # Rule 3: Multiple failed logins for same user
        alerts.extend(self._detect_user_brute_force(df))
        
        # Rule 4: Suspicious IP patterns
        alerts.extend(self._detect_suspicious_ip_patterns(df))
        
        return alerts
    
    def _detect_brute_force_attempts(self, df: pd.DataFrame) -> List[Dict]:
        """Detect brute force attempts from same IP."""
        alerts = []
        
        # Filter failed logins
        failed_logins = df[df['status'] == 'failed'].copy()
        
        if failed_logins.empty:
            return alerts
            
        # Group by IP and count failed attempts in time windows
        for ip in failed_logins['ip_address'].dropna().unique():
            ip_logs = failed_logins[failed_logins['ip_address'] == ip]
            
            # Check for >5 failed attempts in 1 minute
            ip_logs_sorted = ip_logs.sort_values('timestamp')
            
            for i in range(len(ip_logs_sorted)):
                current_time = ip_logs_sorted.iloc[i]['timestamp']
                time_window_start = current_time - timedelta(minutes=1)
                
                window_logs = ip_logs_sorted[
                    (ip_logs_sorted['timestamp'] >= time_window_start) &
                    (ip_logs_sorted['timestamp'] <= current_time)
                ]
                
                if len(window_logs) >= 5:
                    alert = {
                        'timestamp': current_time,
                        'alert_type': 'brute_force_ip',
                        'severity': 'high',
                        'ip_address': ip,
                        'description': f'Multiple failed login attempts from IP {ip}',
                        'count': len(window_logs),
                        'time_window': '1 minute',
                        'affected_users': window_logs['message'].str.extract(r'for (\w+) from')[0].unique().tolist()
                    }
                    alerts.append(alert)
                    break  # Only create one alert per IP
        
        return alerts
    
    def _detect_invalid_user_attempts(self, df: pd.DataFrame) -> List[Dict]:
        """Detect invalid user attempts."""
        alerts = []
        
        invalid_logs = df[df['status'] == 'invalid_user'].copy()
        
        if invalid_logs.empty:
            return alerts
            
        # Group by IP
        for ip in invalid_logs['ip_address'].dropna().unique():
            ip_logs = invalid_logs[invalid_logs['ip_address'] == ip]
            
            if len(ip_logs) >= 3:
                alert = {
                    'timestamp': ip_logs['timestamp'].max(),
                    'alert_type': 'invalid_user_attempts',
                    'severity': 'medium',
                    'ip_address': ip,
                    'description': f'Multiple invalid user attempts from IP {ip}',
                    'count': len(ip_logs),
                    'time_window': 'all time',
                    'invalid_users': ip_logs['message'].str.extract(r'Invalid user (\w+) from')[0].unique().tolist()
                }
                alerts.append(alert)
        
        return alerts
    
    def _detect_user_brute_force(self, df: pd.DataFrame) -> List[Dict]:
        """Detect brute force attempts on specific users."""
        alerts = []
        
        failed_logins = df[df['status'] == 'failed'].copy()
        
        if failed_logins.empty:
            return alerts
            
        # Extract usernames from messages
        failed_logins['username'] = failed_logins['message'].str.extract(r'for (\w+) from')[0]
        
        # Group by username and IP
        for (username, ip), group in failed_logins.groupby(['username', 'ip_address']):
            if len(group) >= 3:
                alert = {
                    'timestamp': group['timestamp'].max(),
                    'alert_type': 'user_brute_force',
                    'severity': 'high',
                    'ip_address': ip,
                    'username': username,
                    'description': f'Multiple failed attempts for user {username} from IP {ip}',
                    'count': len(group),
                    'time_window': 'all time'
                }
                alerts.append(alert)
        
        return alerts
    
    def _detect_suspicious_ip_patterns(self, df: pd.DataFrame) -> List[Dict]:
        """Detect suspicious IP patterns."""
        alerts = []
        
        # Check for IPs from different subnets (potential distributed attack)
        ip_counts = df['ip_address'].value_counts()
        
        # Get IPs with multiple attempts
        suspicious_ips = ip_counts[ip_counts >= 3].index.tolist()
        
        for ip in suspicious_ips:
            ip_logs = df[df['ip_address'] == ip]
            
            # Check if IP appears in different time periods (potential scanning)
            time_diff = ip_logs['timestamp'].max() - ip_logs['timestamp'].min()
            
            if time_diff > timedelta(hours=1) and len(ip_logs) >= 5:
                alert = {
                    'timestamp': ip_logs['timestamp'].max(),
                    'alert_type': 'suspicious_ip_pattern',
                    'severity': 'medium',
                    'ip_address': ip,
                    'description': f'Suspicious activity pattern from IP {ip}',
                    'count': len(ip_logs),
                    'time_window': f'{time_diff.total_seconds()/3600:.1f} hours',
                    'activity_duration': str(time_diff)
                }
                alerts.append(alert)
        
        return alerts
    
    def detect_anomalies(self, df: pd.DataFrame) -> List[Dict]:
        """
        Detect anomalies using Isolation Forest.
        
        Args:
            df: DataFrame with log entries
            
        Returns:
            List of anomaly alerts
        """
        alerts = []
        
        if df.empty or len(df) < 10:
            return alerts
            
        try:
            # Prepare features for anomaly detection
            features = self._prepare_features(df)
            
            if features.empty:
                return alerts
                
            # Train Isolation Forest
            self.anomaly_model = IsolationForest(
                contamination=0.1,  # Expect 10% anomalies
                random_state=42,
                n_estimators=100
            )
            
            # Fit the model
            self.anomaly_model.fit(features)
            
            # Predict anomalies
            predictions = self.anomaly_model.predict(features)
            anomaly_scores = self.anomaly_model.decision_function(features)
            
            # Get anomalous entries
            anomalous_indices = np.where(predictions == -1)[0]
            
            for idx in anomalous_indices:
                if idx < len(df):
                    entry = df.iloc[idx]
                    alert = {
                        'timestamp': entry['timestamp'],
                        'alert_type': 'anomaly',
                        'severity': 'medium',
                        'ip_address': entry['ip_address'],
                        'description': f'Anomalous activity detected from IP {entry["ip_address"]}',
                        'anomaly_score': float(anomaly_scores[idx]),
                        'message': entry['message'],
                        'status': entry['status']
                    }
                    alerts.append(alert)
                    
        except Exception as e:
            print(f"Error in anomaly detection: {e}")
            
        return alerts
    
    def _prepare_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """Prepare features for anomaly detection."""
        features_data = []
        
        # Group by IP to create features
        for ip in df['ip_address'].dropna().unique():
            ip_logs = df[df['ip_address'] == ip]
            
            if len(ip_logs) < 2:
                continue
                
            # Calculate features
            total_attempts = len(ip_logs)
            failed_attempts = len(ip_logs[ip_logs['status'] == 'failed'])
            success_attempts = len(ip_logs[ip_logs['status'] == 'success'])
            invalid_attempts = len(ip_logs[ip_logs['status'] == 'invalid_user'])
            
            # Time-based features
            time_span = (ip_logs['timestamp'].max() - ip_logs['timestamp'].min()).total_seconds()
            attempts_per_hour = total_attempts / max(time_span / 3600, 1)
            
            # Unique users targeted
            unique_users = ip_logs['message'].str.extract(r'for (\w+) from')[0].nunique()
            
            # Feature vector
            feature_vector = [
                total_attempts,
                failed_attempts,
                success_attempts,
                invalid_attempts,
                attempts_per_hour,
                unique_users,
                failed_attempts / max(total_attempts, 1),  # failure rate
                time_span / 3600  # time span in hours
            ]
            
            features_data.append(feature_vector)
        
        if not features_data:
            return pd.DataFrame()
            
        # Create DataFrame and scale features
        features_df = pd.DataFrame(features_data, columns=[
            'total_attempts', 'failed_attempts', 'success_attempts', 'invalid_attempts',
            'attempts_per_hour', 'unique_users', 'failure_rate', 'time_span_hours'
        ])
        
        # Handle infinite values
        features_df = features_df.replace([np.inf, -np.inf], 0)
        features_df = features_df.fillna(0)
        
        return features_df
    
    def get_all_alerts(self, df: pd.DataFrame) -> List[Dict]:
        """
        Get all alerts from both rule-based and anomaly detection.
        
        Args:
            df: DataFrame with log entries
            
        Returns:
            List of all alerts
        """
        all_alerts = []
        
        # Rule-based detection
        rule_alerts = self.detect_rule_based_threats(df)
        all_alerts.extend(rule_alerts)
        
        # Anomaly detection
        anomaly_alerts = self.detect_anomalies(df)
        all_alerts.extend(anomaly_alerts)
        
        # Sort by timestamp
        all_alerts.sort(key=lambda x: x['timestamp'], reverse=True)
        
        return all_alerts
    
    def get_alert_summary(self, alerts: List[Dict]) -> Dict:
        """Get summary statistics for alerts."""
        if not alerts:
            return {
                'total_alerts': 0,
                'high_severity': 0,
                'medium_severity': 0,
                'low_severity': 0,
                'unique_ips': 0,
                'alert_types': {}
            }
        
        alert_df = pd.DataFrame(alerts)
        
        return {
            'total_alerts': len(alerts),
            'high_severity': len(alert_df[alert_df['severity'] == 'high']),
            'medium_severity': len(alert_df[alert_df['severity'] == 'medium']),
            'low_severity': len(alert_df[alert_df['severity'] == 'low']),
            'unique_ips': alert_df['ip_address'].nunique(),
            'alert_types': alert_df['alert_type'].value_counts().to_dict()
        }


if __name__ == "__main__":
    # Test the detector
    from log_parser import LogParser
    
    parser = LogParser()
    detector = SecurityDetector()
    
    # Load sample logs
    df = parser.load_logs("sample_logs/auth.log")
    
    if not df.empty:
        print(f"Loaded {len(df)} log entries")
        
        # Run detection
        alerts = detector.get_all_alerts(df)
        
        print(f"\nDetected {len(alerts)} alerts:")
        for alert in alerts[:5]:  # Show first 5 alerts
            print(f"- {alert['alert_type']}: {alert['description']} (Severity: {alert['severity']})")
        
        # Get summary
        summary = detector.get_alert_summary(alerts)
        print(f"\nAlert Summary:")
        print(f"Total alerts: {summary['total_alerts']}")
        print(f"High severity: {summary['high_severity']}")
        print(f"Medium severity: {summary['medium_severity']}")
        print(f"Unique IPs: {summary['unique_ips']}")
    else:
        print("No log data to analyze")
