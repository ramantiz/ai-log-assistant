# VibeSec AI Log Assistant 🔒

A lightweight prototype of a DevSecOps AI Assistant for security log monitoring and analysis. This MVP demonstrates log ingestion, rule-based detection, anomaly detection, and provides a foundation for future AI integration with Google Gemini API.

## Features

### Core Functionality
- **Log Ingestion**: Read and parse auth.log files and JSON logs
- **Rule-based Detection**: Detect brute force attacks, invalid user attempts, and suspicious patterns
- **Anomaly Detection**: Use Isolation Forest algorithm to identify unusual activity
- **Automated Alerting**: Generate security alerts with severity levels
- **Interactive Dashboard**: Real-time monitoring with Streamlit-based UI

### Dashboard Components
- **Metrics Overview**: Total logs, unique IPs, failed/successful logins, security alerts
- **Timeline Charts**: Login attempts over time with status breakdown
- **IP Activity**: Top 10 most active IP addresses
- **Security Alerts**: Categorized by severity with AI recommendations
- **Recent Events**: Latest log entries in tabular format
- **Search & Filter**: Advanced filtering by status, IP, time range, and message content
- **AI Insights**: Risk scoring and security recommendations

### AI Integration (Placeholder)
- **Recommendations**: AI-generated security recommendations for each alert
- **Threat Intelligence**: Mock threat intelligence data for IP addresses
- **Incident Reports**: Automated security incident reporting
- **Future Ready**: Structured for easy Gemini API integration

## Installation

### Prerequisites
- Python 3.10 or higher
- pip package manager

### Setup
1. **Clone or download the project**
   ```bash
   cd ai-log-assistant
   ```

2. **Install dependencies**
   ```bash
   pip install -r requirements.txt
   ```

3. **Run the application**
   ```bash
   streamlit run app.py
   ```

4. **Access the dashboard**
   - Open your browser to `http://localhost:8501`
   - The application will start automatically

### Quick Test
To verify everything works correctly, you can test the core functionality:
```bash
python -c "from log_parser import LogParser; from detection import SecurityDetector; from ai_helper import AIHelper; print('✅ All modules working!')"
```

## Usage

### Getting Started
1. **Load Sample Data**: Click "Load Sample Log" in the sidebar to test with pre-generated sample data
2. **Upload Your Logs**: Use the file uploader to analyze your own auth.log or JSON log files
3. **Explore Features**: Use the dashboard to monitor security events and analyze patterns

### Sample Data
The included sample log (`sample_logs/auth.log`) contains various security events:
- Successful and failed SSH login attempts
- Brute force attacks from multiple IP addresses
- Invalid user enumeration attempts
- Suspicious activity patterns

### Supported Log Formats

#### Auth.log Format
```
Dec 15 10:30:15 server sshd[1234]: Accepted password for user from 192.168.1.100 port 22 ssh2
Dec 15 10:30:20 server sshd[1235]: Failed password for root from 10.0.0.50 port 22 ssh2
```

#### JSON Format
```json
{"timestamp": "2024-12-15 10:30:15", "ip": "192.168.1.100", "status": "success", "message": "Login successful"}
```

## Project Structure

```
ai-log-assistant/
├── app.py                 # Main Streamlit dashboard
├── log_parser.py          # Log ingestion and parsing
├── detection.py           # Rule-based and anomaly detection
├── ai_helper.py           # AI recommendations (placeholder for Gemini)
├── sample_logs/
│   └── auth.log          # Sample log file for testing
├── requirements.txt       # Python dependencies
└── README.md             # This file
```

## Detection Rules

### Rule-based Detection
- **Brute Force IP**: >5 failed logins from same IP in 1 minute
- **Invalid User Attempts**: Multiple attempts with non-existent usernames
- **User Brute Force**: Multiple failed attempts targeting specific users
- **Suspicious IP Patterns**: Unusual activity patterns and time distributions

### Anomaly Detection
- **Isolation Forest**: Machine learning model to identify unusual login patterns
- **Feature Engineering**: IP activity patterns, failure rates, time distributions
- **Automatic Scoring**: Anomaly scores for each detected pattern

## AI Integration Roadmap

### Current State
- ✅ **Gemini API Integration**: Real AI-powered recommendations
- ✅ **Per-alert Recommendations**: JSON-structured AI advice for each security alert
- ✅ **Global Security Insights**: AI-generated risk scoring and insights
- ✅ **Incident Reports**: AI-generated Markdown incident reports
- ✅ **Fallback System**: Works without API key using mock recommendations

### Future Enhancements
- **Natural Language Queries**: "Show me all failed logins from China"
- **Predictive Analytics**: Forecast potential security threats
- **Automated Response**: Integration with security tools for automatic blocking
- **Advanced Threat Intelligence**: Integration with threat intelligence feeds

## Configuration

### Environment Variables
Create a `.env` file in the project root with your Gemini API key:
```bash
# Get your free API key from: https://makersuite.google.com/app/apikey
GEMINI_API_KEY=your_gemini_api_key_here
```

**Note**: The application works without the API key using fallback recommendations, but for full AI functionality, you'll need a Gemini API key.

### Customization
- Modify detection rules in `detection.py`
- Adjust anomaly detection parameters
- Customize dashboard layout in `app.py`
- Add new log formats in `log_parser.py`

## Troubleshooting

### Common Issues

1. **"No module named 'streamlit'"**
   ```bash
   pip install streamlit
   ```

2. **"File not found" errors**
   - Ensure log files exist in the correct path
   - Check file permissions

3. **Empty dashboard**
   - Load sample data first to test functionality
   - Verify log file format matches expected structure

### Performance Notes
- Large log files (>100MB) may take time to process
- Anomaly detection requires minimum 10 log entries
- Consider log rotation for production use

## Contributing

This is an MVP prototype. Future enhancements could include:
- Additional log formats (Apache, Nginx, etc.)
- More sophisticated detection rules
- Real-time log streaming
- Database integration for historical data
- Advanced visualization options
- Integration with SIEM systems

## License

This project is a prototype for demonstration purposes. Please ensure compliance with your organization's security policies when using in production environments.

## Support

For questions or issues:
1. Check the troubleshooting section above
2. Review the sample data to understand expected formats
3. Ensure all dependencies are properly installed

---

**Note**: This is a lightweight prototype designed for demonstration and testing. For production security monitoring, consider additional features like encryption, authentication, and integration with enterprise security tools.
