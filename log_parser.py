import re
from collections import Counter
import sys

# Threshold for flagging suspicious failed login attempts
FAILED_THRESHOLD = 3


def parse_log_file(file_path):
    """Reads a log file and extracts IP addresses from failed login lines."""
    failed_ips = []
    # Regex pattern to match IPv4 addresses
    ip_pattern = re.compile(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b")

    # Common keywords found in failed authentication logs
    failure_keywords = ["failed password", "authentication failure", "invalid user", "failed login", "401"]

    try:
        with open(file_path, "r", encoding="utf-8") as file:
            for line in file:
                lower_line = line.lower()
                if any(keyword in lower_line for keyword in failure_keywords):
                    match = ip_pattern.search(line)
                    if match:
                        failed_ips.append(match.group())
    except FileNotFoundError:
        print(f"Error: The file '{file_path}' was not found.")
        sys.exit(1)

    return failed_ips


def print_summary(failed_ips):
    """Prints a simple summary report of failed login attempts by IP."""
    print("\n--- Failed Login Summary Report ---")

    if not failed_ips:
        print("No failed login attempts with IP addresses found.")
        return

    ip_counts = Counter(failed_ips)
    print(f"Total failed attempts detected: {len(failed_ips)}\n")

    flagged_count = 0
    for ip, count in ip_counts.most_common():
        status = "[ALERT - Potential Brute Force]" if count >= FAILED_THRESHOLD else "[Normal]"
        if count >= FAILED_THRESHOLD:
            flagged_count += 1
        print(f"IP: {ip:<16} | Failed Attempts: {count:<3} | {status}")

    print(f"\nTotal IPs flagged (>= {FAILED_THRESHOLD} attempts): {flagged_count}")
    print("-----------------------------------\n")


if __name__ == "__main__":
    # Default to sample_auth.log if no file path argument is provided
    log_file = sys.argv[1] if len(sys.argv) > 1 else "sample_auth.log"
    print(f"Scanning log file: {log_file}...")
    detected_ips = parse_log_file(log_file)
    print_summary(detected_ips)
