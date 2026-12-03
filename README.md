# SentinelTrace — starter prototype

SentinelTrace is a defensive file-integrity monitoring prototype. It watches a local test folder, compares files against a trusted SHA-256 baseline, records detected changes, assigns a transparent heuristic risk score, and displays an incident explanation.

## 1. Requirements
- Python 3.10 or newer
- Internet connection for the first dependency installation

## 2. Setup (Windows)
Open Command Prompt or the VS Code terminal inside this folder:

```bash
py -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

If `py` is not recognized, try `python` instead.

## 3. Open the dashboard
Visit: http://127.0.0.1:5000

## 4. Try a safe demonstration
1. Put a few sample text files inside `monitored_files`.
2. Click **Create / Update Baseline**.
3. Edit or add a sample file inside `monitored_files`.
4. Refresh the dashboard and inspect **Tamper history**.

Use only files you own or have permission to monitor. Do not use real passwords, private keys, or confidential documents in the demo.

## Features in this starter
- SHA-256 file integrity checking
- Detection of created, modified, deleted, and moved files
- SQLite tamper/event history
- Heuristic smart risk scoring (0–100)
- Rule-based incident explanation
- Flask dashboard and monitoring controls

## Important design note
The first version uses deterministic rules for risk scoring and incident explanations. It does **not** yet call a generative AI model. This makes the initial prototype predictable and easy to explain. A later phase can add IBM Bob-assisted development and an optional AI API integration. IBM Bob is a coding assistant, not the runtime AI engine for the deployed application.

## Current limitations to improve next
- Add authentication and role-based access.
- Add file-size/type filters and ignore rules.
- Improve event de-duplication for operating-system event bursts.
- Add exportable incident reports.
- Add a secure, opt-in AI explanation provider with secrets stored in environment variables.
- Add tests for baseline, modify, delete, and restore scenarios.

## Project structure
```
SentinelTrace/
  app.py
  requirements.txt
  README.md
  IBM_BOB_PROMPT.md
  monitored_files/
  templates/dashboard.html
  static/style.css
```
