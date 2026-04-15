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
