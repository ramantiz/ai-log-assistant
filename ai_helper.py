"""
AI Helper Module for VibeSec AI Log Assistant

This module provides AI-powered recommendations using Google Gemini API.
Includes fallback to mock recommendations if API is not available.
"""

from typing import Dict, List, Optional
import random
import json
import os
from datetime import datetime

# Gemini API imports
try:
    import google.generativeai as genai
    from dotenv import load_dotenv
    GEMINI_AVAILABLE = True
except ImportError:
    GEMINI_AVAILABLE = False

# Load environment variables
if GEMINI_AVAILABLE:
    load_dotenv()


class AIHelper:
    """Handles AI-powered recommendations and analysis using Gemini API."""
    
    def __init__(self):
        self.mock_recommendations = [
            "Block IP address and add to firewall deny list",
            "Enable rate limiting for SSH connections",
            "Implement two-factor authentication for affected users",
            "Review and strengthen password policies",
            "Set up intrusion detection system monitoring",
            "Consider implementing fail2ban for automatic IP blocking",
            "Review system logs for additional compromise indicators",
            "Update security patches and system configurations",
            "Implement geolocation-based access restrictions",
            "Set up automated alerting for similar attack patterns"
        ]
        
        self.mock_explanations = [
            "This appears to be a brute force attack attempting to gain unauthorized access",
            "Multiple failed login attempts suggest automated attack tools are being used",
            "Invalid user attempts indicate reconnaissance or credential stuffing attacks",
            "Anomalous traffic patterns suggest potential security breach attempts",
            "Unusual login patterns detected that deviate from normal user behavior",
            "High frequency of failed attempts indicates systematic attack methodology",
            "Geographic anomalies suggest potential foreign threat actor involvement",
            "Time-based patterns indicate automated attack scripts or botnets",
            "User enumeration attempts detected through invalid username testing",
            "Suspicious IP reputation and behavior patterns identified"
        ]
        
        # Initialize Gemini API
        self.gemini_model = None
        self.gemini_available = False
        
        if GEMINI_AVAILABLE:
            self._initialize_gemini()
    
    def _initialize_gemini(self):
        """Initialize Gemini API with API key from environment."""
        try:
            api_key = os.getenv('GEMINI_API_KEY')
            if api_key:
                genai.configure(api_key=api_key)
                self.gemini_model = genai.GenerativeModel('gemini-1.5-flash')
                self.gemini_available = True
                print("✅ Gemini API initialized successfully")
            else:
                print("⚠️ GEMINI_API_KEY not found in environment variables")
        except Exception as e:
            print(f"❌ Failed to initialize Gemini API: {e}")
            self.gemini_available = False
    
    def generate_recommendation(self, alert: Dict) -> Dict:
        """
        Generate AI recommendation for a security alert using Gemini API.
        
        Args:
            alert: Alert dictionary containing alert details
            
        Returns:
            Dictionary with recommendation and metadata
        """
        if self.gemini_available and self.gemini_model:
            try:
                # Prepare alert data for Gemini
                alert_data = {
                    'alert_type': alert.get('alert_type', 'unknown'),
                    'severity': alert.get('severity', 'medium'),
                    'ip_address': alert.get('ip_address', 'unknown'),
                    'description': alert.get('description', 'No description'),
                    'timestamp': str(alert.get('timestamp', 'unknown')),
                    'count': alert.get('count', 'N/A')
                }
                
                prompt = f"""You are a cybersecurity assistant.  
Analyze this security alert and return ONLY JSON with a short recommendation.  

Alert: {json.dumps(alert_data, indent=2)}

Respond in JSON:
{{
  "recommendation": "short actionable advice"
}}"""
                
                response = self.gemini_model.generate_content(
                    prompt,
                    generation_config=genai.types.GenerationConfig(
                        temperature=0.2,
                        max_output_tokens=200
                    )
                )
                
                # Parse JSON response
                try:
                    response_text = response.text.strip()
                    # Remove markdown code blocks if present
                    if '```json' in response_text:
                        response_text = response_text.split('```json')[1].split('```')[0].strip()
                    elif '```' in response_text:
                        response_text = response_text.split('```')[1].split('```')[0].strip()
                    
                    result = json.loads(response_text)
                    return {
                        'recommendation': result.get('recommendation', 'No recommendation available'),
                        'source': 'gemini',
                        'confidence': 'high',
                        'timestamp': datetime.now().isoformat()
                    }
                except json.JSONDecodeError:
                    # Fallback if JSON parsing fails
                    return {
                        'recommendation': response.text.strip(),
                        'source': 'gemini',
                        'confidence': 'medium',
                        'timestamp': datetime.now().isoformat()
                    }
                    
            except Exception as e:
                print(f"⚠️ Gemini API error: {e}")
                return self._get_fallback_recommendation(alert)
        else:
            return self._get_fallback_recommendation(alert)
    
    def _get_fallback_recommendation(self, alert: Dict) -> str:
        """Generate fallback recommendation when Gemini is not available."""
        alert_type = alert.get('alert_type', 'unknown')
        severity = alert.get('severity', 'medium')
        ip_address = alert.get('ip_address', 'unknown')
        
        # Select appropriate recommendation based on alert type
        if alert_type == 'brute_force_ip':
            recommendation = f"Recommendation: Block IP {ip_address} and implement rate limiting. " + \
                           random.choice(self.mock_recommendations)
        elif alert_type == 'invalid_user_attempts':
            recommendation = f"Recommendation: Monitor IP {ip_address} for user enumeration. " + \
                           random.choice(self.mock_recommendations)
        elif alert_type == 'user_brute_force':
            recommendation = f"Recommendation: Strengthen authentication for affected user. " + \
                           random.choice(self.mock_recommendations)
        elif alert_type == 'suspicious_ip_pattern':
            recommendation = f"Recommendation: Investigate IP {ip_address} for potential threats. " + \
                           random.choice(self.mock_recommendations)
        elif alert_type == 'anomaly':
            recommendation = f"Recommendation: Investigate anomalous activity from IP {ip_address}. " + \
                           random.choice(self.mock_recommendations)
        else:
            recommendation = f"Recommendation: Review security logs and implement monitoring. " + \
                           random.choice(self.mock_recommendations)
        
        return {
            'recommendation': recommendation,
            'source': 'fallback',
            'confidence': 'medium',
            'timestamp': datetime.now().isoformat()
        }
    
    def generate_explanation(self, alert: Dict) -> str:
        """
        Generate AI explanation for a security alert.
        
        Args:
            alert: Alert dictionary containing alert details
            
        Returns:
            AI-generated explanation string
        """
        # Placeholder for future Gemini API integration
        alert_type = alert.get('alert_type', 'unknown')
        
        if alert_type == 'brute_force_ip':
            explanation = "Brute force attack detected: Multiple failed login attempts from the same IP address within a short time window."
        elif alert_type == 'invalid_user_attempts':
            explanation = "Invalid user attempts detected: Attackers are trying to enumerate valid usernames on the system."
        elif alert_type == 'user_brute_force':
            explanation = "User-targeted brute force: Multiple failed attempts targeting a specific user account."
        elif alert_type == 'suspicious_ip_pattern':
            explanation = "Suspicious IP pattern detected: Unusual activity patterns that deviate from normal behavior."
        elif alert_type == 'anomaly':
            explanation = "Anomalous activity detected: Machine learning model identified unusual patterns in login behavior."
        else:
            explanation = random.choice(self.mock_explanations)
        
        return explanation
    
    def analyze_threat_intelligence(self, ip_address: str) -> Dict:
        """
        Analyze threat intelligence for an IP address.
        
        Args:
            ip_address: IP address to analyze
            
        Returns:
            Dictionary with threat intelligence data
        """
        # Placeholder for future threat intelligence API integration
        # For now, return mock data
        
        mock_threat_data = {
            'ip_address': ip_address,
            'reputation_score': random.randint(0, 100),
            'threat_level': random.choice(['low', 'medium', 'high']),
            'country': random.choice(['Unknown', 'China', 'Russia', 'United States', 'Germany']),
            'is_tor_exit': random.choice([True, False]),
            'is_proxy': random.choice([True, False]),
            'known_malware': random.choice([True, False]),
            'last_seen': '2024-12-15',
            'attack_types': random.sample(['brute_force', 'ddos', 'scanning', 'malware'], 
                                       random.randint(1, 3))
        }
        
        return mock_threat_data
    
    def generate_incident_report(self, alerts: List[Dict]) -> str:
        """
        Generate comprehensive incident report using Gemini API.
        
        Args:
            alerts: List of security alerts
            
        Returns:
            Formatted incident report string in Markdown
        """
        if not alerts:
            return "No security incidents detected."
        
        if self.gemini_available and self.gemini_model:
            try:
                # Prepare alerts data for Gemini
                alerts_data = []
                for alert in alerts:
                    alerts_data.append({
                        'alert_type': alert.get('alert_type', 'unknown'),
                        'severity': alert.get('severity', 'medium'),
                        'ip_address': alert.get('ip_address', 'unknown'),
                        'description': alert.get('description', 'No description'),
                        'timestamp': str(alert.get('timestamp', 'unknown')),
                        'count': alert.get('count', 'N/A')
                    })
                
                prompt = f"""You are a security incident responder.  
Here is a list of alerts: {json.dumps(alerts_data, indent=2)}

Write a concise incident report in Markdown. Include:
- Executive summary
- Most dangerous IPs
- Attack patterns
- Recommended next steps

Format as clean Markdown with headers and bullet points."""
                
                response = self.gemini_model.generate_content(
                    prompt,
                    generation_config=genai.types.GenerationConfig(
                        temperature=0.2,
                        max_output_tokens=500
                    )
                )
                
                return response.text.strip()
                    
            except Exception as e:
                print(f"⚠️ Gemini API error: {e}")
                return self._get_fallback_incident_report(alerts)
        else:
            return self._get_fallback_incident_report(alerts)
    
    def _get_fallback_incident_report(self, alerts: List[Dict]) -> str:
        """Generate fallback incident report when Gemini is not available."""
        if not alerts:
            return "No security incidents detected."
        
        # Count alert types
        alert_counts = {}
        for alert in alerts:
            alert_type = alert.get('alert_type', 'unknown')
            alert_counts[alert_type] = alert_counts.get(alert_type, 0) + 1
        
        # Generate report
        report = "=== SECURITY INCIDENT REPORT ===\n\n"
        report += f"Total Incidents: {len(alerts)}\n"
        report += f"Report Generated: {self._get_current_timestamp()}\n\n"
        
        report += "INCIDENT BREAKDOWN:\n"
        for alert_type, count in alert_counts.items():
            report += f"- {alert_type.replace('_', ' ').title()}: {count} incidents\n"
        
        report += "\nRECOMMENDED ACTIONS:\n"
        unique_ips = set(alert.get('ip_address') for alert in alerts if alert.get('ip_address'))
        for ip in list(unique_ips)[:5]:  # Limit to first 5 IPs
            recommendation = self._get_fallback_recommendation({'alert_type': 'general', 'ip_address': ip})
            report += f"- IP {ip}: {recommendation}\n"
        
        report += "\nNEXT STEPS:\n"
        report += "1. Review all flagged IP addresses\n"
        report += "2. Implement recommended security measures\n"
        report += "3. Monitor for similar attack patterns\n"
        report += "4. Update security policies as needed\n"
        
        return report
    
    def _get_current_timestamp(self) -> str:
        """Get current timestamp string."""
        from datetime import datetime
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    def get_security_insights(self, df, alerts: List[Dict]) -> Dict:
        """
        Generate security insights from logs and alerts using Gemini API.
        
        Args:
            df: DataFrame with log entries
            alerts: List of security alerts
            
        Returns:
            Dictionary with security insights
        """
        if df.empty:
            return {'insights': [], 'risk_score': 0, 'unique_users': 0}
        
        # Calculate basic metrics
        total_logs = len(df)
        failed_logins = len(df[df['status'] == 'failed'])
        unique_ips = df['ip_address'].nunique()
        unique_users = df['message'].str.extract(r'for (\w+) from')[0].nunique()
        
        if self.gemini_available and self.gemini_model:
            try:
                # Prepare summary data for Gemini
                summary_data = {
                    'total_logs': total_logs,
                    'failed_logins': failed_logins,
                    'success_logins': len(df[df['status'] == 'success']),
                    'unique_ips': unique_ips,
                    'unique_users': unique_users,
                    'total_alerts': len(alerts),
                    'high_severity_alerts': len([a for a in alerts if a.get('severity') == 'high']),
                    'medium_severity_alerts': len([a for a in alerts if a.get('severity') == 'medium']),
                    'alert_types': list(set([a.get('alert_type', 'unknown') for a in alerts])),
                    'time_span_hours': (df['timestamp'].max() - df['timestamp'].min()).total_seconds() / 3600 if not df.empty else 0
                }
                
                prompt = f"""You are a cybersecurity analyst.  
Here is a summary of logs and alerts:  
{json.dumps(summary_data, indent=2)}

Return ONLY JSON with:
{{
  "risk_score": number 0-100,
  "insights": ["bullet insight 1", "bullet insight 2", ...]
}}"""
                
                response = self.gemini_model.generate_content(
                    prompt,
                    generation_config=genai.types.GenerationConfig(
                        temperature=0.2,
                        max_output_tokens=300
                    )
                )
                
                # Parse JSON response
                try:
                    response_text = response.text.strip()
                    # Remove markdown code blocks if present
                    if '```json' in response_text:
                        response_text = response_text.split('```json')[1].split('```')[0].strip()
                    elif '```' in response_text:
                        response_text = response_text.split('```')[1].split('```')[0].strip()
                    
                    result = json.loads(response_text)
                    return {
                        'insights': result.get('insights', []),
                        'risk_score': result.get('risk_score', 0),
                        'risk_level': self._get_risk_level(result.get('risk_score', 0)),
                        'total_logs': total_logs,
                        'failed_logins': failed_logins,
                        'unique_ips': unique_ips,
                        'unique_users': unique_users,
                        'source': 'gemini',
                        'timestamp': datetime.now().isoformat()
                    }
                except json.JSONDecodeError:
                    # Fallback if JSON parsing fails
                    return self._get_fallback_insights(df, alerts)
                    
            except Exception as e:
                print(f"⚠️ Gemini API error: {e}")
                return self._get_fallback_insights(df, alerts)
        else:
            return self._get_fallback_insights(df, alerts)
    
    def _get_fallback_insights(self, df, alerts: List[Dict]) -> Dict:
        """Generate fallback insights when Gemini is not available."""
        if df.empty:
            return {'insights': [], 'risk_score': 0, 'unique_users': 0}
        
        insights = []
        risk_score = 0
        
        # Calculate basic metrics
        total_logs = len(df)
        failed_logins = len(df[df['status'] == 'failed'])
        unique_ips = df['ip_address'].nunique()
        unique_users = df['message'].str.extract(r'for (\w+) from')[0].nunique()
        
        # Generate insights
        if failed_logins / total_logs > 0.3:
            insights.append("High failure rate detected - potential brute force activity")
            risk_score += 30
        
        if unique_ips > 10:
            insights.append("Multiple IP addresses detected - potential distributed attack")
            risk_score += 20
        
        if len(alerts) > 5:
            insights.append("Multiple security alerts triggered - elevated threat level")
            risk_score += 25
        
        # Time-based insights
        if not df.empty:
            time_span = (df['timestamp'].max() - df['timestamp'].min()).total_seconds() / 3600
            if time_span < 1 and total_logs > 20:
                insights.append("High activity volume in short time window - potential attack")
                risk_score += 15
        
        return {
            'insights': insights,
            'risk_score': min(risk_score, 100),
            'risk_level': self._get_risk_level(min(risk_score, 100)),
            'total_logs': total_logs,
            'failed_logins': failed_logins,
            'unique_ips': unique_ips,
            'unique_users': unique_users,
            'source': 'fallback',
            'timestamp': datetime.now().isoformat()
        }
    
    def _get_risk_level(self, risk_score: int) -> str:
        """Convert risk score to risk level."""
        if risk_score >= 80:
            return 'critical'
        elif risk_score >= 60:
            return 'high'
        elif risk_score >= 40:
            return 'medium'
        elif risk_score >= 20:
            return 'low'
        else:
            return 'minimal'


# Gemini API integration is now fully implemented in the AIHelper class above


if __name__ == "__main__":
    # Test the AI helper
    ai_helper = AIHelper()
    
    # Test alert
    test_alert = {
        'alert_type': 'brute_force_ip',
        'severity': 'high',
        'ip_address': '192.168.1.100',
        'description': 'Multiple failed login attempts'
    }
    
    recommendation = ai_helper.generate_recommendation(test_alert)
    explanation = ai_helper.generate_explanation(test_alert)
    
    print("AI Helper Test:")
    print(f"Recommendation: {recommendation}")
    print(f"Explanation: {explanation}")
    
    # Test threat intelligence
    threat_data = ai_helper.analyze_threat_intelligence('192.168.1.100')
    print(f"\nThreat Intelligence: {threat_data}")
    
    # Test incident report
    test_alerts = [test_alert]
    report = ai_helper.generate_incident_report(test_alerts)
    print(f"\nIncident Report:\n{report}")
