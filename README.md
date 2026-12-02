# 🛡️ SentinelTrace
### AI-Assisted Intelligent File Integrity Monitoring & Threat Detection System

SentinelTrace is a Python-based cybersecurity project designed to monitor files, detect unauthorized changes, and identify potentially suspicious file activities.

It uses SHA-256 hashing to verify file integrity and provides a dashboard to visualize detected events, risk levels, and file activity.

---

## 🚀 Project Overview

Important files can be vulnerable to unauthorized modification, deletion, or suspicious activities. Manually checking file integrity is time-consuming and inefficient.

SentinelTrace addresses this problem through automated file monitoring, hash-based integrity verification, risk assessment, and centralized event tracking.

## ✨ Key Features

- **Real-Time File Monitoring:** Detects file creation, modification, and deletion.
- **SHA-256 Hash Verification:** Generates cryptographic hashes to identify file changes.
- **Smart Risk Scoring:** Assigns risk scores to detected events.
- **Risk Classification:** Categorizes events into LOW, MEDIUM, HIGH, and CRITICAL levels.
- **Security Dashboard:** Displays file monitoring information and security statistics.
- **Data Visualization:** Presents security event analytics through graphical charts.
- **Tamper History:** Maintains a record of detected file activities.
- **Folder Monitoring:** Supports monitoring of configured folders.

## 🛠️ Technologies Used

| Technology | Purpose |
|---|---|
| Python | Core programming language |
| Flask | Backend web framework |
| Watchdog | Real-time file system monitoring |
| SHA-256 | File integrity verification |
| SQLite | Event and monitoring data storage |
| HTML5 & CSS3 | Frontend design |
| JavaScript | Dashboard interactions |
| Chart.js | Data visualization |

## ⚙️ Project Architecture

1. **File Monitoring:** Watchdog observes the configured directories.
2. **Hash Generation:** SHA-256 generates file hashes.
3. **Change Detection:** The system identifies file creation, modification, and deletion.
4. **Risk Assessment:** Detected events are evaluated and assigned risk levels.
5. **Database Storage:** Event information is stored in SQLite.
6. **Dashboard Visualization:** Flask displays monitoring results and security analytics.

## 📂 Project Structure

```text
SentinelTrace/
│
├── app.py
├── templates/
│   └── dashboard.html
│
├── static/
│   ├── style.css
│   └── script.js
│
├── monitored_files/
├── requirements.txt
├── README.md
└── .git
