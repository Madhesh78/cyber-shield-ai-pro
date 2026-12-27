# Cyber Shield AI — Youth Social Media Safety Edition

A full-stack educational cyber-safety platform designed to help young users recognize common social-media, gaming, giveaway, impersonation, phishing, and message scam warning signs.

## Features
- Account registration/login (local demo)
- URL structure risk screening
- Email and message text screening for common scam patterns
- Social-media/gaming scam phrase categories and safety advice
- Youth-friendly safety center
- Interactive cyber-safety quiz
- Per-user dashboard and scan history
- CSV export
- Privacy-first storage: pasted email/message text is analyzed in memory but not saved; URL history retains hostname only.

## Important limitations
This version uses transparent rule-based heuristics, not a trained AI/ML model, social-network account verification, or live threat-intelligence feeds. It cannot prove that a profile is fake, identify a scammer, or guarantee that a URL/message is safe. A "low risk" result is not a safety guarantee. It does not connect to or monitor Instagram, WhatsApp, YouTube, games, or other social accounts.

## Run (Windows PowerShell)
```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
py app.py
```
Open http://127.0.0.1:5000 and create a test account.

## Run (macOS/Linux)
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

## Safety and privacy for minors
- Do not paste real names, phone numbers, school names, addresses, passwords, OTPs, private photos, or identifying details.
- The app does not store pasted email/message text in scan history. Scan type, risk score, verdict, reasons, and timestamp are stored. For URL scans, only the hostname is retained.
- Use this as an awareness and classroom demonstration tool, not as a substitute for trusted adult support, platform reporting, or emergency help.
- Never encourage a child to confront a suspected scammer. Pause, do not share information or money, block/report where appropriate, preserve evidence safely, and tell a trusted adult.
- Before public deployment, add CSRF protection, rate limiting, HTTPS, production session settings, security review, and age-appropriate privacy/legal review. Set a strong SECRET_KEY and disable Flask debug mode.
