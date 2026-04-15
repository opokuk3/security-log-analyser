# Security Log Analyser

## Overview
Security Log Analyser is a Python-based command-line tool for parsing Linux authentication logs and identifying suspicious activity. It is designed as a SOC-style security project that demonstrates log parsing, detection engineering, and alert generation.

## Features
- Parse Linux-style auth logs
- Detect repeated failed SSH login attempts
- Detect successful login after repeated failures
- Detect password spraying behaviour
- Detect privileged command execution
- Export analysis results to JSON
- Generate a structured terminal report

## Technologies Used
- Python
- argparse
- regex
- dataclasses
- JSON

## How to Run

1. Clone the repository
2. Run the analyser on a log file:

```bash
python analyser.py sample_auth.log

Optional: export findings to JSON:

python analyser.py sample_auth.log --json-out report.json
Example Detection Use Cases
brute-force login attempts against a single account
password spraying across multiple usernames
successful login after repeated failures
privilege escalation through sudo usage
Learning Outcomes

This project demonstrates:

security-focused log parsing
detection logic design
event classification
suspicious activity reporting
Python development for blue-team style workflows
Disclaimer

This project was created for educational purposes. Sample logs are used for controlled security analysis and demonstration
