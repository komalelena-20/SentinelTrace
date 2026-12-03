# Prompt for IBM Bob — SentinelTrace

You are helping develop SentinelTrace, a defensive cybersecurity student project.

Read the existing code before changing it. Preserve the current Flask + SQLite + Watchdog architecture unless you explain why a change is necessary. Make one small, testable change at a time.

## Project goal
Build a reliable file integrity monitoring application that:
1. Monitors a user-selected local folder (initial demo folder: `monitored_files/`).
2. Uses SHA-256 to compare current files against an explicitly created trusted baseline.
3. Records created, modified, deleted, and moved-file events in SQLite.
4. Assigns a transparent risk score from 0–100 and LOW/MEDIUM/HIGH severity.
5. Explains each event in plain language.
6. Shows a clear dashboard and tamper-history timeline.

## Required features
- Smart Risk Scoring: explainable factors such as event type, sensitive file extension/name, repeated changes in a short period, and whether the file is in a configured critical folder. Show why points were added.
- AI Incident Explanation: create an optional provider interface. The app must continue working without an AI key. Never send file contents, secrets, or personal data to an AI service; send only minimal event metadata. Label AI-generated explanations clearly and retain a rule-based fallback.
- Tamper History: retain timestamp, relative file path, event type, old/new SHA-256 hashes, score, severity, explanation, and whether the event was reviewed.
- Baseline safety: never silently update the trusted baseline after a detected change. Only update it after an explicit user action.
- Testing: add automated tests for baseline creation, file modification, deletion, new files, risk scoring, and incident explanation.

## Engineering requirements
- Keep paths constrained to the configured monitored folder.
- Use parameterized SQL queries.
- Do not expose the Flask app to the public internet; keep the demo bound to 127.0.0.1.
- Do not store API keys in source code. Use environment variables.
- Add clear error handling and comments suitable for a B.Tech project viva.
- Do not claim that a heuristic score proves an attack. Explain it is a prioritization signal.
- Before editing, summarize the plan. After editing, list changed files and exact commands to test.

Start by reviewing the existing code and proposing the smallest next improvement. Do not rewrite the whole project at once.
