"""
Log Analysis MCP Server
--------------------------------
Exposes a tool that parses authentication/system logs and flags
suspicious patterns: brute-force attempts, repeated failures from one
source, and unusual access times.

Run standalone for testing:
    python server.py
"""

import re
from collections import Counter, defaultdict
from datetime import datetime
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("log-analysis-agent")

# Matches lines like:
# 2026-07-14 02:13:05 FAILED_LOGIN user=admin ip=45.33.32.156
LOG_LINE_PATTERN = re.compile(
    r"(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+"
    r"(?P<event>\w+)\s+user=(?P<user>\S+)\s+ip=(?P<ip>\S+)"
)

BRUTE_FORCE_THRESHOLD = 5  # failed logins from same IP = flag it


@mcp.tool()
def analyze_log_file(log_content: str) -> dict:
    """
    Analyze authentication log content for suspicious activity such as
    brute-force login attempts, repeated failures from a single IP, and
    unusual access hours. Use this when the user provides log file content
    or asks to check logs for anomalies.

    Args:
        log_content: Raw text content of the log file, one event per line,
            formatted as "TIMESTAMP EVENT user=USER ip=IP".

    Returns:
        dict with total_events, failed_logins, flagged_ips (brute-force
        suspects), unusual_hour_events, and a human-readable summary.
    """
    lines = log_content.strip().splitlines()
    failed_by_ip = defaultdict(int)
    event_counts = Counter()
    unusual_hour_events = []
    total_parsed = 0

    for line in lines:
        match = LOG_LINE_PATTERN.search(line)
        if not match:
            continue

        total_parsed += 1
        event = match.group("event").upper()
        ip = match.group("ip")
        timestamp_str = match.group("timestamp")
        event_counts[event] += 1

        if event in ("FAILED_LOGIN", "FAILED", "LOGIN_FAILED"):
            failed_by_ip[ip] += 1

        try:
            hour = datetime.strptime(timestamp_str, "%Y-%m-%d %H:%M:%S").hour
            if hour < 5 or hour > 23:
                unusual_hour_events.append({"timestamp": timestamp_str, "ip": ip})
        except ValueError:
            pass

    flagged_ips = [
        {"ip": ip, "failed_attempts": count}
        for ip, count in failed_by_ip.items()
        if count >= BRUTE_FORCE_THRESHOLD
    ]
    flagged_ips.sort(key=lambda x: x["failed_attempts"], reverse=True)

    summary_parts = [f"Parsed {total_parsed} log events."]
    if flagged_ips:
        top = flagged_ips[0]
        summary_parts.append(
            f"Brute-force pattern detected: {top['ip']} made "
            f"{top['failed_attempts']} failed login attempts."
        )
    if unusual_hour_events:
        summary_parts.append(
            f"{len(unusual_hour_events)} event(s) occurred at unusual hours."
        )
    if not flagged_ips and not unusual_hour_events:
        summary_parts.append("No suspicious patterns detected.")

    return {
        "total_events": total_parsed,
        "event_breakdown": dict(event_counts),
        "flagged_ips": flagged_ips,
        "unusual_hour_events": unusual_hour_events,
        "summary": " ".join(summary_parts),
    }


if __name__ == "__main__":
    mcp.run()
