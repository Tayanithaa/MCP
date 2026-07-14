# Multi-Agent MCP Cyber Defense Platform

Three independent MCP servers (Threat Intelligence, Log Analysis, Report
Generation), coordinated by one orchestrator (MCP client) to turn a single
natural-language-style request into a synthesized security incident report.

## Project structure

```
cyber-defense-mcp/
├── threat_intel_agent/
│   └── server.py          # MCP server: check_ip_reputation, check_file_hash
├── log_analysis_agent/
│   └── server.py          # MCP server: analyze_log_file
├── report_agent/
│   └── server.py          # MCP server: generate_incident_report
├── orchestrator/
│   └── orchestrator.py    # MCP client: connects to all 3, routes, chains
├── sample_data/
│   └── sample.log         # Test log with a brute-force pattern baked in
├── requirements.txt
└── .env.example
```

## Setup

```bash
python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt

cp .env.example .env
# Open .env and paste in free API keys (optional — see below)
```

Free API keys (all optional — the project runs on realistic **mock data**
if you skip this, so you can demo immediately):
- `ABUSEIPDB_KEY` — https://www.abuseipdb.com/register (free tier)
- `VIRUSTOTAL_KEY` — https://www.virustotal.com/gui/join-us (free tier)
- `GROQ_API_KEY` — https://console.groq.com (free tier)

## Running it

```bash
cd orchestrator

# Check a suspicious IP only
python orchestrator.py --ip 45.33.32.156

# Analyze a log file only
python orchestrator.py --log ../sample_data/sample.log

# Full chained investigation (both agents feed the report agent)
python3 orchestrator.py --ip 45.33.32.156 --log ../sample_data/sample.log
```

No manual server startup needed — the orchestrator launches each MCP
server as a subprocess over stdio and talks to it directly.

## How it works

1. **Orchestrator** receives the request (an IP, a log file, or both)
2. It **routes** to only the relevant agent(s) — this is the "decides
   which agent(s) to call" logic
3. Each agent is a fully independent MCP server exposing its own tool(s)
   with a schema (name, description, typed arguments) that the SDK
   generates automatically from the Python function signature
4. Results from Threat Intel + Log Analysis are **merged** and passed to
   the Report Generation agent, which synthesizes one plain-language,
   severity-scored incident report

## Testing each agent standalone

Each server can be run and inspected on its own:
```bash
cd threat_intel_agent && python3 server.py
```
It'll hang waiting on stdio — that's correct, it's waiting for a client.
To actually test its logic, either connect it via the orchestrator, or
temporarily add a `print()` test call inside `if __name__ == "__main__":`.

## Extending this

Adding a 4th agent (e.g., a Vulnerability Scanner using the NVD API) means:
1. Create `vuln_scanner_agent/server.py` with the same `FastMCP` pattern
2. Add it to the orchestrator's `MCPAgent` connections
3. Add a routing condition for when it should be called

No other file needs to change — this is the composability MCP gives you.
