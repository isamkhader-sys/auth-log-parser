# auth-log-parser
Simple Python script to parse authentication logs and flag repeated failed login attempts.
# Auth Log Parser

A simple beginner Python script that reads system and authentication log files (`.log` or `.txt`) and flags repeated failed login attempts. 

I built this as a practice project to help spot potential brute-force activity faster during basic log reviews without having to read through raw logs manually.

## What It Does
- Takes a `.log` or `.txt` file as input.
- Searches for common failed login indicators (`Failed password`, `Authentication failure`, `Invalid user`, `Failed login`, `401`).
- Extracts the source IPv4 addresses and counts how many times each IP failed.
- Outputs a clean summary report flagging IPs that exceed a set threshold (default: 3 failed attempts).

## Requirements
- Python 3.x
- No external libraries needed (uses only built-in `re`, `collections`, and `sys` modules).

## How to Run

1. Clone or download this repository:
   ```bash
   git clone https://github.com
   cd auth-log-parser
   ```

2. Run the script using the included sample log file:
   ```bash
   python log_parser.py
   ```

3. Or pass your own `.log` or `.txt` file path:
   ```bash
   python log_parser.py path/to/your_logs.txt
   ```

## Example Output
```text
Scanning log file: sample_auth.log...

--- Failed Login Summary Report ---
Total failed attempts detected: 9

IP: 45.33.32.156     | Failed Attempts: 4   | [ALERT - Potential Brute Force]
IP: 185.220.101.4    | Failed Attempts: 3   | [ALERT - Potential Brute Force]
IP: 10.0.0.45        | Failed Attempts: 1   | [Normal]
IP: 203.0.113.88     | Failed Attempts: 1   | [Normal]

Total IPs flagged (>= 3 attempts): 2
-----------------------------------
```

## License
This project is licensed under the MIT License.
