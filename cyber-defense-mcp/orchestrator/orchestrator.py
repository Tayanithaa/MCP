"""
Orchestrator
--------------------------------
The MCP *client*. Connects to the three agent servers (Threat Intel,
Log Analysis, Report Generation), decides which agent(s) a request
needs, calls them, and chains the Report agent over the combined result.

Usage:
    python orchestrator.py --ip 45.33.32.156 --log ../sample_data/sample.log
    python orchestrator.py --ip 8.8.8.8
    python orchestrator.py --log ../sample_data/sample.log
"""

import argparse
import asyncio
import json
import os
import sys
from contextlib import AsyncExitStack

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

HERE = os.path.dirname(os.path.abspath(__file__))
THREAT_INTEL_SERVER = os.path.join(HERE, "..", "threat_intel_agent", "server.py")
LOG_ANALYSIS_SERVER = os.path.join(HERE, "..", "log_analysis_agent", "server.py")
REPORT_SERVER = os.path.join(HERE, "..", "report_agent", "server.py")


class MCPAgent:
    """Thin wrapper: launches one MCP server as a subprocess and gives you
    a call_tool() method, so the orchestrator can talk to it like a function."""

    def __init__(self, name: str, script_path: str):
        self.name = name
        self.script_path = script_path
        self.session: ClientSession | None = None

    async def connect(self, stack: AsyncExitStack):
        params = StdioServerParameters(command=sys.executable, args=[self.script_path])
        read, write = await stack.enter_async_context(stdio_client(params))
        self.session = await stack.enter_async_context(ClientSession(read, write))
        await self.session.initialize()

    async def call_tool(self, tool_name: str, arguments: dict) -> dict:
        result = await self.session.call_tool(tool_name, arguments)
        # MCP tool results come back as content blocks; extract the text/JSON payload
        text = result.content[0].text
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return {"raw": text}


async def run_investigation(ip: str | None, log_path: str | None):
    async with AsyncExitStack() as stack:
        threat_agent = MCPAgent("threat-intel", THREAT_INTEL_SERVER)
        log_agent = MCPAgent("log-analysis", LOG_ANALYSIS_SERVER)
        report_agent = MCPAgent("report-gen", REPORT_SERVER)

        print("Connecting to agents...")
        await threat_agent.connect(stack)
        await log_agent.connect(stack)
        await report_agent.connect(stack)
        print("All 3 agents connected.\n")

        findings = {}

        # --- Routing logic: call only the agents relevant to this request ---
        if ip:
            print(f"[Orchestrator] Routing to Threat Intel Agent for IP: {ip}")
            findings["threat_intel"] = await threat_agent.call_tool(
                "check_ip_reputation", {"ip_address": ip}
            )
            print(f"  -> {findings['threat_intel']}\n")

        if log_path:
            print(f"[Orchestrator] Routing to Log Analysis Agent for: {log_path}")
            with open(log_path, "r") as f:
                log_content = f.read()
            findings["log_analysis"] = await log_agent.call_tool(
                "analyze_log_file", {"log_content": log_content}
            )
            print(f"  -> {findings['log_analysis']}\n")

        if not findings:
            print("No IP or log file provided — nothing to investigate.")
            return

        # --- Chaining: pass combined findings to the Report agent ---
        print("[Orchestrator] Routing combined findings to Report Generation Agent")
        report = await report_agent.call_tool(
            "generate_incident_report", {"findings_json": json.dumps(findings)}
        )

        print("\n" + "=" * 60)
        print("FINAL INCIDENT REPORT")
        print("=" * 60)
        print(f"Severity: {report.get('severity', 'unknown').upper()}")
        print(report.get("report", "No report generated."))
        print("=" * 60)

async def run_investigation_api(ip: str | None, log_content: str | None) -> dict:
    async with AsyncExitStack() as stack:
        threat_agent = MCPAgent("threat-intel", THREAT_INTEL_SERVER)
        log_agent = MCPAgent("log-analysis", LOG_ANALYSIS_SERVER)
        report_agent = MCPAgent("report-gen", REPORT_SERVER)

        await threat_agent.connect(stack)
        await log_agent.connect(stack)
        await report_agent.connect(stack)

        findings = {}

        if ip:
            findings["threat_intel"] = await threat_agent.call_tool(
                "check_ip_reputation", {"ip_address": ip}
            )

        if log_content:
            findings["log_analysis"] = await log_agent.call_tool(
                "analyze_log_file", {"log_content": log_content}
            )

        if not findings:
            return {"error": "No IP or log content provided."}

        report = await report_agent.call_tool(
            "generate_incident_report", {"findings_json": json.dumps(findings)}
        )
        
        return {
            "findings": findings,
            "report": report
        }


def main():
    parser = argparse.ArgumentParser(description="Cyber Defense MCP Orchestrator")
    parser.add_argument("--ip", help="Suspicious IP address to check")
    parser.add_argument("--log", help="Path to a log file to analyze")
    args = parser.parse_args()

    asyncio.run(run_investigation(args.ip, args.log))


if __name__ == "__main__":
    main()
