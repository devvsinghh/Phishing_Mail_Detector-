# 🛡️ Phishing Mail Detector

A web application that analyzes emails and determines whether they appear to be **phishing** using rule-based detection. Built with **Python**, **Flask**, and a premium cybersecurity-themed UI.

---

## 🎯 Features

| Feature | Description |
|---|---|
| **Email Input** | Paste any email (including headers) for analysis |
| **10 Detection Rules** | Suspicious URLs, urgent language, password/OTP requests, generic greetings, suspicious sender, threats, PII requests, grammar hints, attachment mentions |
| **Risk Score** | Visual 0–100 score with animated ring chart |
| **Verdict** | **Safe** / **Suspicious** / **Likely Phishing** |
| **Detected Indicators** | Lists every triggered rule |
| **Safety Tips** | Contextual recommendations based on findings |
| **Sample Email** | One-click demo with a realistic phishing email |

---

## 🛠 Tech Stack

| Component | Technology |
|---|---|
| Frontend | HTML, CSS, JavaScript |
| Backend | Python, Flask |
| Detection | Rule-based (regex + keyword matching) |

---

## 📁 Project Structure

```
Phishing-Mail-Detector/
├── app.py              # Flask web server
├── detector.py         # Phishing detection engine
├── requirements.txt    # Python dependencies
├── README.md
├── templates/
│   ├── index.html      # Email input page
│   └── result.html     # Analysis results page
└── static/
    ├── style.css       # Cybersecurity-themed styles
    └── script.js       # Frontend interactivity
```

---

## 🚀 Getting Started

### Prerequisites

- Python 3.9+

### Installation

```bash
# 1. Clone or navigate to the project
cd Phishing_Mail_Detector

# 2. Create a virtual environment (recommended)
python -m venv venv
venv\Scripts\activate        # Windows
# source venv/bin/activate   # macOS/Linux

# 3. Install dependencies
pip install -r requirements.txt

# 4. Run the application
python app.py
```

### Usage

1. Open your browser at **http://127.0.0.1:5000**
2. Paste an email into the text area (or click **Load Sample**)
3. Click **Analyze Email**
4. View the risk score, verdict, indicators, and safety tips

---

## 🔍 Detection Rules

| # | Rule | Score |
|---|---|---|
| 1 | Suspicious / shortened URLs | +20 |
| 2 | Urgent / pressuring language | +15 |
| 3 | Password request | +20 |
| 4 | OTP / verification code request | +18 |
| 5 | Generic greeting | +10 |
| 6 | Suspicious sender address/domain | +8–10 |
| 7 | Threatening language | +15 |
| 8 | Personal/financial info request | +18 |
| 9 | Common phishing grammar | +12 |
| 10 | Suspicious attachment reference | +10 |

**Verdict thresholds:** Score ≥ 60 → *Likely Phishing* · Score ≥ 30 → *Suspicious* · Below 30 → *Safe*

---

## 📝 License

This project is open source and available under the [MIT License](LICENSE).
