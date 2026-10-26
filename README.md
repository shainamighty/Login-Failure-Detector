# Login Failure Detector

A Python-based security log analyzer that detects suspicious authentication patterns, including brute-force attacks and password spraying.

## Overview

Login Failure Detector analyzes authentication logs to identify repeated failed login attempts and suspicious activity targeting multiple user accounts.

This project was developed to practice Python programming and defensive cybersecurity techniques, with a focus on log parsing, detection logic, input validation, automated testing, and security alert reporting.

## Features

- **Authentication log parsing:** Reads structured log entries and ignores empty or malformed lines.
- **Brute-force detection:** Identifies repeated failed login attempts against the same username from the same source IP address.
- **Password-spraying detection:** Identifies failed login attempts from the same source IP address targeting multiple unique usernames.
- **Time-window analysis:** Evaluates suspicious activity within configurable time windows.
- **Severity classification:** Assigns alert severity according to configured detection rules.
- **Security reports:** Displays detected alerts in the console and saves them to a text file.
- **Input validation:** Validates detection parameters and event data.
- **Automated testing:** Includes tests for log parsing, detection logic, and alert reporting.

## Project Structure

```text
Login-Failure-Detector/
├── data/
│   └── auth.log
├── reports/
│   └── security_alerts.txt
├── src/
│   ├── alert.py
│   ├── detector.py
│   ├── log_parser.py
│   └── main.py
├── tests/
│   ├── test_alert.py
│   ├── test_detector.py
│   └── test_log_parser.py
├── requirements.txt
└── README.md
```

## Requirements

- Python 3.13 or a compatible Python 3 version
- Git (optional, for cloning the repository)

## Installation

Clone the repository:

```bash
git clone https://github.com/LeanGnzlz/Login-Failure-Detector.git
cd Login-Failure-Detector
```

Create a virtual environment:

```powershell
python -m venv venv
```

Activate it using Windows PowerShell:

```powershell
.\venv\Scripts\Activate.ps1
```

Install the dependencies listed in `requirements.txt`:

```powershell
python -m pip install -r requirements.txt
```

## Usage

Run the application from the project root directory:

```powershell
python .\src\main.py
```

The application reads authentication events from `data/auth.log`, runs both detection methods, displays the resulting alerts, and saves them to:

```text
reports/security_alerts.txt
```

The report is overwritten on each run. The destination directory is created automatically if it does not exist.

## Detection Methods

### Brute-Force Detection

Identifies repeated failed login attempts associated with the same source IP address and username.

The default threshold is **5 failed attempts within 300 seconds**.

### Password-Spraying Detection

Identifies failed login attempts from the same source IP address targeting multiple unique usernames within a time window.

The default threshold is **5 unique usernames within 300 seconds**.

### Alert Severity

Brute-force alerts use the following severity thresholds:

| Failed Attempts | Severity |
|---|---|
| 5–9 | LOW |
| 10–19 | MEDIUM |
| 20 or more | HIGH |

Password-spraying alerts currently use the **MEDIUM** severity level.

## Running Tests

Run the complete test suite from the project root:

```powershell
python -m pytest -v
```

The test suite covers detection thresholds, time windows, invalid inputs, separate detection episodes, out-of-order events, log parsing, and alert generation.

## Limitations

- The application analyzes log files; it does not monitor authentication activity in real time.
- Detection results identify suspicious patterns but do not independently confirm that an attack occurred.
- Detection thresholds and severity levels are rule-based and may require adjustment for different environments.
- The included logs are sample data and do not represent a live production environment.

## Disclaimer

This project is intended for educational purposes and defensive security analysis.

## Author

Developed as a personal project to practice Python programming and cybersecurity log analysis.
