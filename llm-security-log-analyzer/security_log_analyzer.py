"""
SecurityLogAnalyzer — Phase 1 Capstone Project
===============================================
Integrates Phase 1 concepts:
- Prompt engineering (system prompts, few-shot, structured outputs)
- Temperature control per task type
- Function calling with an iterative execution loop
- Structured outputs with validation and error handling

Requirements:
    pip install ollama
    ollama pull qwen2.5:14b

Usage:
    python security_log_analyzer.py
"""

import json
import ollama

from datetime import datetime
from typing import Optional


# ==============================================================================
# CONFIGURATION
# ==============================================================================

MODEL = "qwen2.5:14b"
MAX_TOOL_ITERATIONS = 10  # Safety cap for the function calling loop


# ==============================================================================
# TOOL IMPLEMENTATIONS (functions the LLM can request)
# The LLM never executes code — it only decides what to call and with what args.
# Execution always happens here, on the Python side.
# ==============================================================================

def get_ip_reputation(ip: str) -> dict:
    """
    Queries IP reputation from threat intelligence databases.
    Production replacement: VirusTotal API, AbuseIPDB, Shodan, etc.
    """
    threat_db = {
        "45.33.32.156":   {"score": 95, "category": "C2_server",     "country": "RU", "reports": 847},
        "185.220.101.45": {"score": 88, "category": "tor_exit_node", "country": "DE", "reports": 203},
        "192.168.1.105":  {"score": 15, "category": "internal",      "country": "ES", "reports": 2},
        "10.0.0.23":      {"score": 0,  "category": "internal",      "country": "ES", "reports": 0},
    }
    return threat_db.get(ip, {"score": -1, "category": "unknown", "country": "unknown", "reports": 0})


def get_user_activity(username: str) -> dict:
    """
    Retrieves recent user activity from the SIEM.
    Production replacement: Splunk, Elastic SIEM, Microsoft Sentinel, etc.
    """
    activity_db = {
        "john.doe": {"logins_24h": 3,  "active_alerts": 0, "last_login": "09:15:33", "status": "normal"},
        "admin":    {"logins_24h": 47, "active_alerts": 5, "last_login": "03:42:17", "status": "suspicious"},
        "jane.doe": {"logins_24h": 1,  "active_alerts": 0, "last_login": "08:30:00", "status": "normal"},
    }
    return activity_db.get(username, {"logins_24h": 0, "active_alerts": 0, "status": "unknown"})


def create_incident(severity: str, description: str, affected_systems: list) -> dict:
    """
    Creates a security incident in the SIEM.
    Production replacement: PagerDuty, Jira, ServiceNow, etc.
    """
    # Validate before executing — never trust LLM arguments blindly,
    # especially for functions with side effects.
    valid_severities = {"critical", "high", "medium", "low"}
    if severity not in valid_severities:
        return {"error": f"Invalid severity: '{severity}'. Valid values: {valid_severities}"}

    incident_id = f"INC-{datetime.now().strftime('%Y%m%d%H%M%S')}"
    return {
        "incident_id": incident_id,
        "status": "open",
        "severity": severity,
        "description": description,
        "affected_systems": affected_systems,
        "created_at": datetime.now().isoformat(),
    }


# Function registry: maps tool names to their implementations.
# Used in the execution loop to dispatch calls by name.
AVAILABLE_FUNCTIONS = {
    "get_ip_reputation": get_ip_reputation,
    "get_user_activity": get_user_activity,
    "create_incident": create_incident,
}


# ==============================================================================
# TOOL DEFINITIONS (what the LLM sees)
# Tool descriptions are prompts. Ambiguous descriptions produce incorrect calls.
# Each description specifies: what it does, what it returns, and when to use it.
# ==============================================================================

TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "get_ip_reputation",
            "description": (
                "Queries the reputation of an IP address against threat intelligence databases. "
                "Returns a threat score (0-100, where 100 is maximum threat), "
                "category (C2_server, tor_exit_node, internal, unknown), and report count. "
                "Use this when the log contains an external or suspicious IP address."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "ip": {"type": "string", "description": "IPv4 address to query"}
                },
                "required": ["ip"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_user_activity",
            "description": (
                "Retrieves recent activity for a user from the SIEM: "
                "login count in the last 24h, number of active alerts, and overall status. "
                "Use this when the log references a specific username."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "username": {
                        "type": "string",
                        "description": "Username to query (e.g. john.doe, admin)"
                    }
                },
                "required": ["username"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "create_incident",
            "description": (
                "Creates a security incident in the SIEM. "
                "Use this ONLY after confirming a real threat through available tools. "
                "Do NOT use for false positives or informational events."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "severity": {
                        "type": "string",
                        "enum": ["critical", "high", "medium", "low"],
                        "description": "Incident severity level"
                    },
                    "description": {
                        "type": "string",
                        "description": "Clear, concise description of the incident in English"
                    },
                    "affected_systems": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "List of affected systems or hostnames"
                    },
                },
                "required": ["severity", "description", "affected_systems"],
            },
        },
    },
]


# ==============================================================================
# SYSTEM PROMPT
# Kept separate from code: in production this lives in a config file or a
# prompt management system (LangSmith, LangFuse, Promptfoo).
# ==============================================================================

SYSTEM_PROMPT = """You are an autonomous security analyst specialized in threat intelligence.

When you receive a security log or alert:
1. Identify what information you need (IPs, usernames, etc.)
2. Query the available tools to gather context
3. Critically analyze the results
4. If you confirm a real threat, create an incident with the correct severity
5. Provide a clear summary: what happened, what you found, what action you took

Severity criteria:
- CRITICAL: active compromise, malware, C2 communication, confirmed exfiltration
- HIGH: strong threat indicators, unauthorized access
- MEDIUM: anomalous behavior without confirmed compromise
- LOW: informational events, likely false positives

Rules:
- Do not create incidents for normal events or false positives
- Keep the final summary concise and actionable
- Always respond in English"""


# ==============================================================================
# FAST TRIAGE (Few-shot prompting + Structured Output)
# Simple classification task: no function calling needed.
# Temperature 0.0 for maximum consistency and reproducibility.
# ==============================================================================

# Few-shot examples cover edge cases, not just the easy ones.
# This is what separates a production prompt from a notebook prompt.
FEW_SHOT_EXAMPLES = [
    ("Ransomware process detected encrypting /var/data", "CRITICAL"),
    ("Failed SSH login attempt, 3 retries from external IP", "HIGH"),
    ("User changed their own password during business hours", "LOW"),
    ("500 failed auth attempts in 60 seconds on API gateway", "HIGH"),
    ("Outbound connection to known C2 server", "CRITICAL"),
    ("Scheduled backup job completed successfully", "LOW"),
    ("New admin account created outside business hours", "HIGH"),
]


def quick_classify(log: str) -> Optional[dict]:
    """
    Fast log classification without function calling.
    Used for initial triage before deep analysis.

    Techniques:
    - Few-shot prompting
    - Structured output (single label)
    - Temperature 0.0 (maximum consistency)
    """
    few_shot_text = "\n".join([
        f"Log: {inp}\nClassification: {out}"
        for inp, out in FEW_SHOT_EXAMPLES
    ])

    prompt = f"""{few_shot_text}
Log: {log}
Classification:"""

    response = ollama.chat(
        model=MODEL,
        messages=[
            {
                "role": "system",
                "content": (
                    "Classify security logs as: CRITICAL, HIGH, MEDIUM, or LOW. "
                    "Respond with the classification label only — no explanation, no punctuation."
                )
            },
            {"role": "user", "content": prompt},
        ],
        options={"temperature": 0.0, "num_predict": 10},
    )

    level = response.message.content.strip().upper()
    valid_levels = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}

    # If the output is not parseable, surface the error explicitly.
    # Never silently swallow unexpected model outputs in production.
    if level not in valid_levels:
        return {"error": "invalid_classification", "raw": level}

    return {"level": level, "log": log}


# ==============================================================================
# DEEP ANALYSIS (Function Calling loop)
# For logs that require external context before a decision can be made.
# ==============================================================================

def deep_analyze(log: str, verbose: bool = True) -> str:
    """
    Deep analysis via iterative function calling.
    The LLM decides which tools it needs, requests them one by one,
    and generates a final analysis once it has enough context.

    The loop runs until the LLM stops requesting tools or MAX_TOOL_ITERATIONS
    is reached — whichever comes first.
    """
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": f"Analyze this security log:\n\n{log}"},
    ]

    iteration = 0

    while iteration < MAX_TOOL_ITERATIONS:
        iteration += 1

        response = ollama.chat(
            model=MODEL,
            messages=messages,
            tools=TOOLS,
            options={"temperature": 0.0},
        )

        # No tool calls means the LLM has finished its analysis
        if not response.message.tool_calls:
            return response.message.content

        # Append LLM response to conversation history
        messages.append({
            "role": "assistant",
            "content": response.message.content or "",
            "tool_calls": response.message.tool_calls,
        })

        # Execute each requested tool and feed results back to the LLM
        for tool_call in response.message.tool_calls:
            fn_name = tool_call.function.name
            fn_args = tool_call.function.arguments

            if verbose:
                print(f"  → {fn_name}({json.dumps(fn_args)})")

            if fn_name in AVAILABLE_FUNCTIONS:
                # Always wrap in try/except: LLM arguments can be malformed,
                # wrong types, or missing required fields.
                try:
                    result = AVAILABLE_FUNCTIONS[fn_name](**fn_args)
                except TypeError as e:
                    result = {"error": f"Invalid arguments: {str(e)}"}
            else:
                result = {"error": f"Unknown function: {fn_name}"}

            if verbose:
                print(f"  ← {json.dumps(result)}\n")

            # Return tool result to the LLM to continue reasoning
            messages.append({
                "role": "tool",
                "content": json.dumps(result),
            })

    return "Error: maximum tool iteration limit reached."


# ==============================================================================
# MAIN CLASS
# ==============================================================================

class SecurityLogAnalyzer:
    """
    Two-mode security log analyzer:
    - Fast triage: label-only classification, no external tools (few-shot, temp=0)
    - Deep analysis: iterative function calling for logs that need external context
    """

    def __init__(self, model: str = MODEL, verbose: bool = True):
        self.model = model
        self.verbose = verbose

    def triage(self, logs: list[str]) -> list[dict]:
        """Fast classification of multiple logs."""
        return [quick_classify(log) for log in logs]

    def analyze(self, log: str) -> str:
        """Deep analysis of a single log via function calling."""
        return deep_analyze(log, verbose=self.verbose)

    def pipeline(self, logs: list[str]) -> None:
        """
        Full pipeline:
        1. Fast triage on all logs
        2. Deep analysis only on CRITICAL and HIGH
        
        This mirrors production architecture: don't send everything to the
        most expensive path. Triage first, escalate selectively.
        """
        print("=" * 60)
        print("PHASE 1: FAST TRIAGE")
        print("=" * 60)

        triage_results = self.triage(logs)
        for item in triage_results:
            if "error" not in item:
                print(f"[{item['level']:8s}] {item['log'][:70]}")

        # Escalate only logs that require immediate attention
        priority_logs = [
            item for item in triage_results
            if "level" in item and item["level"] in {"CRITICAL", "HIGH"}
        ]

        if not priority_logs:
            print("\nNo high-priority logs detected.")
            return

        print(f"\n{len(priority_logs)} log(s) escalated for deep analysis.\n")

        print("=" * 60)
        print("PHASE 2: DEEP ANALYSIS")
        print("=" * 60)

        for item in priority_logs:
            print(f"\nAnalyzing [{item['level']}]: {item['log'][:60]}...")
            print("-" * 40)
            result = self.analyze(item["log"])
            print(f"\nConclusion:\n{result}")
            print("=" * 60)


# ==============================================================================
# DEMO
# ==============================================================================

if __name__ == "__main__":
    analyzer = SecurityLogAnalyzer(verbose=True)

    logs = [
        # Real threats
        "Outbound connection to 45.33.32.156:4444 from workstation WS-042",
        "Multiple failed SSH attempts from 185.220.101.45 to auth-server-02, 127 attempts in 60 seconds",
        "admin login detected at 03:42 from internal IP 10.0.0.23",
        # Normal events
        "User john.doe logged in successfully from 10.0.0.23 at 09:15:33",
        "Scheduled backup completed on db-server-01 at 02:00:00",
    ]

    analyzer.pipeline(logs)
