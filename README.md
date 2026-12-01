# Automation---Automated-SSH-Intrusion-Detection-and-Prevention-System# Automated SSH Intrusion Detection and Prevention System

## Project Overview

This project investigates the use of security automation to detect and prevent suspicious SSH authentication activity within a controlled Linux laboratory environment.

The system combines custom Python scripts with Fail2ban to demonstrate automated log analysis, threshold-based intrusion detection, real-time monitoring, structured security reporting and automated firewall enforcement.

## Project Objectives

- Automatically identify failed SSH authentication attempts.
- Extract source IP addresses and timestamps using regular expressions.
- Detect suspicious authentication patterns using configurable thresholds and time windows.
- Generate machine-readable JSON and JSONL security reports.
- Implement automated IP banning using Fail2ban.
- Evaluate detection accuracy and alert-generation latency within controlled experiments.

## Technologies Used

- Python 3
- Ubuntu Linux on WSL2
- Kali Linux on Oracle VirtualBox
- OpenSSH
- Fail2ban
- Rsyslog
- Linux network namespaces
- Regular expressions
- JSON and JSONL
- Matplotlib

## Main Components

- `ssh_detector.py` — Offline authentication log analysis.
- `realtime_detector.py` — Real-time authentication monitoring.
- `realtime_detector_test.py` — Isolated real-time detector validation.
- `evaluate_results.py` — Experimental performance analysis and graph generation.

## Usage

Batch detection:

`python3 ssh_detector.py logs/experiment_a.log --threshold 5 --window 60`

Real-time monitoring:

`sudo python3 -u realtime_detector.py`

Performance evaluation:

`python3 evaluate_results.py`

## Experimental Results

The experiments demonstrated that detection effectiveness depends on the configured time window. A 60-second window generated no alerts for seven distributed failures, while a 300-second window successfully identified suspicious activity.

Fail2ban successfully blocked the laboratory client following repeated failed SSH authentication attempts.

The Python real-time detector successfully identified five synthetic authentication events and generated a structured security alert with a measured latency of approximately 420 milliseconds.

## Limitations

The experiments were conducted in an isolated laboratory environment. Real-time Python alert generation was validated using synthetic authentication events. Further testing is required to evaluate detection accuracy, false positives and performance under realistic production workloads.

## Ethical Considerations

All security testing was conducted against authorised systems within a controlled laboratory environment for educational and defensive cybersecurity research purposes.
