AutoRedX is a Streamlit-based security assessment application that scans authorized target hosts for common open ports and identifies potential risks. It uses Nmap for reconnaissance when available and falls back to socket-based scanning otherwise.

The application analyzes discovered services using predefined rules, calculates a risk score, generates security findings and recommendations, stores scan history in SQLite, and creates downloadable text reports.
