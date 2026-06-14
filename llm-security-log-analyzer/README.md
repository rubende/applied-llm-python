# LLM Security Log Analyzer

Autonomous security log analysis agent built with Qwen2.5 and Ollama. Classifies, investigates, and triages security events using prompt engineering and function calling — no paid APIs required.

## What it does

Given a list of security logs, the analyzer runs a two-phase pipeline:

1. **Fast triage** — classifies every log as `CRITICAL`, `HIGH`, `MEDIUM`, or `LOW` using few-shot prompting at temperature 0.0
2. **Deep analysis** — for `CRITICAL` and `HIGH` logs only, runs an autonomous function calling loop that queries threat intelligence, retrieves user activity, and creates incidents when a real threat is confirmed

```
[CRITICAL] Outbound connection to 45.33.32.156:4444 from WS-042
[HIGH    ] 127 failed SSH attempts from 185.220.101.45 in 60 seconds
[HIGH    ] admin login at 03:42 from internal IP
[LOW     ] john.doe logged in successfully at 09:15
[LOW     ] Scheduled backup completed on db-server-01
```

```
Deep analysis — CRITICAL log:
  → get_ip_reputation({"ip": "45.33.32.156"})
  ← {"score": 95, "categoria": "C2_server", "pais": "RU", "reportes": 847}
  → create_incident({"severidad": "critico", ...})
  ← {"incident_id": "INC-20260614031522", "estado": "abierto"}

Conclusion: Confirmed C2 communication from WS-042 to a known Russian
command-and-control server (threat score 95/100, 847 reports).
Incident INC-20260614031522 created. Recommended action: isolate host immediately.
```

## Key design decisions

**Temperature 0.0 for classification and extraction.** These tasks require deterministic, reproducible outputs. Higher temperature introduces variance that breaks JSON parsing and produces inconsistent severity labels at scale.

**Two-phase pipeline instead of deep analysis for every log.** Running function calling on every log is expensive in tokens and latency. Fast triage filters first; deep analysis runs only where it adds value.

**Hard iteration limit on the function calling loop.** Without a cap, a poorly scoped system prompt can send the agent into an infinite tool-calling loop. `MAX_TOOL_ITERATIONS = 10` is a safety boundary for production.

**Validate LLM arguments before execution.** The LLM can return malformed arguments — wrong types, missing fields, out-of-range values. Every function call is wrapped in a try/except and validated before execution, especially for functions with side effects (incident creation).

**Tool descriptions are prompts.** The LLM decides which function to call based entirely on the natural language description in the tool spec. Ambiguous descriptions produce incorrect or redundant calls. Each description specifies what the tool does, what it returns, and *when to use it*.

## Stack

- **Model:** `qwen2.5:14b` via Ollama (runs locally, no API key needed)
- **Techniques:** few-shot prompting, structured outputs, function calling
- **Python:** 3.11+

## Setup

```bash
# 1. Install Ollama — https://ollama.com
ollama pull qwen2.5:14b

# 2. Install dependencies
pip install ollama

# 3. Run
python security_log_analyzer.py
```

## Project structure

```
llm-security-log-analyzer/
├── security_log_analyzer.py   # Main implementation
└── README.md
```

## Concepts covered

| Concept | Where |
|---|---|
| Few-shot prompting | `quick_classify()` — severity classification |
| Structured outputs | JSON extraction with validation and error handling |
| Temperature control | 0.0 for extraction, adjustable for analysis |
| Function calling loop | `deep_analyze()` — iterative tool use |
| Argument validation | Try/except wrapping all tool executions |
| System prompt design | Behavior, criteria, and output format separated from user prompt |

## Extending this project

The simulated functions (`get_ip_reputation`, `get_user_activity`, `create_incident`) are drop-in replacements for real integrations:

- **Threat intelligence:** VirusTotal API, AbuseIPDB, Shodan
- **SIEM:** Splunk, Elastic SIEM, Microsoft Sentinel
- **Incident management:** PagerDuty, Jira, ServiceNow

Replace the function bodies, keep the signatures, and the agent works against real infrastructure without changing the prompt or the loop logic.
