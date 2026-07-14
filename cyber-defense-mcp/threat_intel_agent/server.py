"""
Threat Intelligence MCP Server
--------------------------------
Exposes tools to check IP and file-hash reputation using free-tier APIs
(AbuseIPDB for IPs, VirusTotal for hashes).

Run standalone for testing:
    python server.py
"""

import os
import requests
from dotenv import load_dotenv
from mcp.server.fastmcp import FastMCP

load_dotenv()

ABUSEIPDB_KEY = os.getenv("ABUSEIPDB_KEY", "")
VIRUSTOTAL_KEY = os.getenv("VIRUSTOTAL_KEY", "")

mcp = FastMCP("threat-intel-agent")


@mcp.tool()
def check_ip_reputation(ip_address: str) -> dict:
    """
    Check an IP address's abuse/reputation score using AbuseIPDB.
    Use this when the user mentions a suspicious IP address, login attempt
    source, or asks to verify whether an IP is malicious.

    Args:
        ip_address: The IPv4 or IPv6 address to check, e.g. "45.33.32.156"

    Returns:
        dict with abuse_confidence_score (0-100), total_reports, country,
        and is_malicious (bool, True if score > 50).
    """
    if not ABUSEIPDB_KEY:
        return _mock_ip_result(ip_address)

    try:
        url = "https://api.abuseipdb.com/api/v2/check"
        headers = {"Key": ABUSEIPDB_KEY, "Accept": "application/json"}
        params = {"ipAddress": ip_address, "maxAgeInDays": 90}
        resp = requests.get(url, headers=headers, params=params, timeout=10)
        resp.raise_for_status()
        data = resp.json().get("data", {})

        return {
            "ip": ip_address,
            "abuse_confidence_score": data.get("abuseConfidenceScore", 0),
            "total_reports": data.get("totalReports", 0),
            "country": data.get("countryCode", "Unknown"),
            "isp": data.get("isp", "Unknown"),
            "is_malicious": data.get("abuseConfidenceScore", 0) > 50,
        }
    except Exception as e:
        return {"ip": ip_address, "error": str(e), "is_malicious": False}


@mcp.tool()
def check_file_hash(file_hash: str) -> dict:
    """
    Check a file hash (MD5/SHA1/SHA256) against VirusTotal's malware database.
    Use this when the user provides a file hash or asks whether a file is malware.

    Args:
        file_hash: The MD5, SHA1, or SHA256 hash string of the file.

    Returns:
        dict with malicious_count, total_engines, and is_malicious (bool).
    """
    if not VIRUSTOTAL_KEY:
        return _mock_hash_result(file_hash)

    try:
        url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
        headers = {"x-apikey": VIRUSTOTAL_KEY}
        resp = requests.get(url, headers=headers, timeout=10)
        resp.raise_for_status()
        stats = resp.json()["data"]["attributes"]["last_analysis_stats"]

        malicious = stats.get("malicious", 0)
        total = sum(stats.values())

        return {
            "hash": file_hash,
            "malicious_count": malicious,
            "total_engines": total,
            "is_malicious": malicious > 0,
        }
    except Exception as e:
        return {"hash": file_hash, "error": str(e), "is_malicious": False}


def _mock_ip_result(ip_address: str) -> dict:
    """Fallback used when no API key is configured, so the demo still runs."""
    is_suspicious = ip_address.startswith(("45.", "185.", "194."))
    return {
        "ip": ip_address,
        "abuse_confidence_score": 92 if is_suspicious else 3,
        "total_reports": 47 if is_suspicious else 0,
        "country": "RU" if is_suspicious else "US",
        "isp": "Unknown (mock data - set ABUSEIPDB_KEY for real results)",
        "is_malicious": is_suspicious,
    }


def _mock_hash_result(file_hash: str) -> dict:
    return {
        "hash": file_hash,
        "malicious_count": 0,
        "total_engines": 70,
        "is_malicious": False,
        "note": "mock data - set VIRUSTOTAL_KEY for real results",
    }


if __name__ == "__main__":
    mcp.run()
