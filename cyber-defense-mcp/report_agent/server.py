"""
Report Generation MCP Server
--------------------------------
Exposes a tool that takes structured findings from the Threat Intel and
Log Analysis agents and synthesizes them into a clear, human-readable
security incident report using an LLM (Groq).

Run standalone for testing:
    python server.py
"""

import os
import json
from dotenv import load_dotenv
from mcp.server.fastmcp import FastMCP

load_dotenv()

GROQ_API_KEY = os.getenv("GROQ_API_KEY", "")
mcp = FastMCP("report-generation-agent")

SYSTEM_PROMPT = (
    "You are a security analyst assistant. You are given raw JSON findings "
    "from a threat-intelligence check and/or a log analysis check. Write a "
    "short, clear incident summary (max 150 words) for a non-expert reader. "
    "State: (1) what was found, (2) how severe it is, (3) one concrete "
    "recommended action. Do not invent facts not present in the findings."
)


@mcp.tool()
def generate_incident_report(findings_json: str) -> dict:
    """
    Generate a plain-language security incident report from combined
    findings produced by the Threat Intelligence and/or Log Analysis
    agents. Use this as the final step after gathering findings, to
    produce the response shown to the user.

    Args:
        findings_json: A JSON string containing the combined findings,
            e.g. {"threat_intel": {...}, "log_analysis": {...}}.

    Returns:
        dict with "report" (the generated text) and "severity"
        ("low", "medium", or "high").
    """
    try:
        findings = json.loads(findings_json)
    except json.JSONDecodeError:
        findings = {"raw": findings_json}

    severity = _estimate_severity(findings)

    if not GROQ_API_KEY:
        return {
            "report": _mock_report(findings, severity),
            "severity": severity,
            "note": "mock report - set GROQ_API_KEY for LLM-generated summaries",
        }

    try:
        from groq import Groq

        client = Groq(api_key=GROQ_API_KEY)
        response = client.chat.completions.create(
            model="llama-3.3-70b-versatile",
            messages=[
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": json.dumps(findings, indent=2)},
            ],
            temperature=0.3,
            max_tokens=300,
        )
        report_text = response.choices[0].message.content
        return {"report": report_text, "severity": severity}
    except Exception as e:
        return {
            "report": _mock_report(findings, severity),
            "severity": severity,
            "error": str(e),
        }


def _estimate_severity(findings: dict) -> str:
    """Simple rule-based severity scoring from the raw findings."""
    threat = findings.get("threat_intel", {})
    logs = findings.get("log_analysis", {})

    is_malicious_ip = threat.get("is_malicious", False)
    has_brute_force = bool(logs.get("flagged_ips"))

    if is_malicious_ip and has_brute_force:
        return "high"
    if is_malicious_ip or has_brute_force:
        return "medium"
    return "low"


def _mock_report(findings: dict, severity: str) -> str:
    threat = findings.get("threat_intel", {})
    logs = findings.get("log_analysis", {})
    lines = [f"Severity: {severity.upper()}."]

    if threat.get("is_malicious"):
        lines.append(
            f"IP {threat.get('ip')} is flagged malicious "
            f"({threat.get('abuse_confidence_score')}% confidence, "
            f"{threat.get('total_reports')} reports)."
        )
    if logs.get("flagged_ips"):
        top = logs["flagged_ips"][0]
        lines.append(
            f"Brute-force activity detected from {top['ip']} "
            f"({top['failed_attempts']} failed attempts)."
        )
    if severity == "high":
        lines.append("Recommended action: block the IP immediately and force a password reset.")
    elif severity == "medium":
        lines.append("Recommended action: monitor the source closely and consider a temporary block.")
    else:
        lines.append("No action required at this time.")

    return " ".join(lines)


if __name__ == "__main__":
    mcp.run()
