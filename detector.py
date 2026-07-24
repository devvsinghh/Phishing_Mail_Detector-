"""
Phishing Mail Detector - Rule-Based Detection Engine
Analyzes email text for phishing indicators and returns a risk assessment.
"""

import re


def analyze_email(email_text: str) -> dict:
    """
    Analyze an email for phishing indicators using rule-based detection.

    Args:
        email_text: The raw email text to analyze.

    Returns:
        A dictionary containing:
            - risk_score (int): 0-100 risk score
            - verdict (str): "Safe", "Suspicious", or "Likely Phishing"
            - reasons (list[str]): List of detected phishing indicators
            - tips (list[str]): Safety recommendations
    """
    if not email_text or not email_text.strip():
        return {
            "risk_score": 0,
            "verdict": "Safe",
            "reasons": [],
            "tips": ["Paste an email to analyze it."],
        }

    email_lower = email_text.lower()
    reasons = []
    score = 0

    # ── Rule 1: Suspicious URLs ──────────────────────────────────────────
    url_pattern = re.compile(
        r'https?://[^\s<>"\']+', re.IGNORECASE
    )
    urls = url_pattern.findall(email_text)
    suspicious_url_keywords = [
        "bit.ly", "tinyurl", "goo.gl", "t.co", "ow.ly",
        "is.gd", "buff.ly", "adf.ly", "shorte.st",
        "login", "verify", "secure", "account", "update",
        "confirm", "banking", "signin", "click-here",
        ".xyz", ".tk", ".ml", ".ga", ".cf", ".top", ".buzz",
        ".ru", ".cn",
    ]
    has_suspicious_url = False
    for url in urls:
        url_low = url.lower()
        if any(kw in url_low for kw in suspicious_url_keywords):
            has_suspicious_url = True
            break
        # IP-address URLs are suspicious
        if re.search(r'https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', url):
            has_suspicious_url = True
            break
    if has_suspicious_url:
        reasons.append("Suspicious URL detected")
        score += 20
    elif urls:
        # Any URL still adds a small amount of risk
        score += 5

    # ── Rule 2: Urgent / Pressuring Language ─────────────────────────────
    urgency_phrases = [
        "act now", "immediate action", "urgent", "expire",
        "hurry", "last chance", "limited time", "don't delay",
        "right away", "as soon as possible", "within 24 hours",
        "within 48 hours", "immediately", "time sensitive",
        "action required", "respond immediately", "act immediately",
        "final warning", "final notice", "deadline",
    ]
    if any(phrase in email_lower for phrase in urgency_phrases):
        reasons.append("Urgent / pressuring language")
        score += 15

    # ── Rule 3: Password Request ─────────────────────────────────────────
    password_phrases = [
        "your password", "enter your password", "confirm your password",
        "reset your password", "update your password",
        "password has expired", "change your password",
        "verify your password", "send your password",
        "share your password", "provide your password",
    ]
    if any(phrase in email_lower for phrase in password_phrases):
        reasons.append("Password request detected")
        score += 20

    # ── Rule 4: OTP / Verification Code Request ──────────────────────────
    otp_phrases = [
        "otp", "one-time password", "one time password",
        "verification code", "security code", "confirm code",
        "send the code", "share the code", "provide the code",
        "enter the code", "your code is",
    ]
    if any(phrase in email_lower for phrase in otp_phrases):
        reasons.append("OTP / verification code request")
        score += 18

    # ── Rule 5: Generic Greeting ─────────────────────────────────────────
    generic_greetings = [
        "dear customer", "dear user", "dear account holder",
        "dear sir", "dear madam", "dear sir/madam",
        "dear valued customer", "dear member",
        "dear client", "dear subscriber",
        "hello user", "hi customer",
    ]
    if any(g in email_lower for g in generic_greetings):
        reasons.append("Generic greeting (not personalized)")
        score += 10

    # ── Rule 6: Suspicious Sender Cues ───────────────────────────────────
    sender_cues = [
        "noreply@", "no-reply@", "support@", "admin@",
        "security@", "helpdesk@", "service@",
        "do-not-reply@", "info@",
    ]
    sender_domain_cues = [
        ".xyz", ".tk", ".ml", ".ga", ".cf",
        ".top", ".buzz", ".ru", ".cn",
    ]
    from_match = re.search(r'from:\s*(.+)', email_lower)
    if from_match:
        sender = from_match.group(1)
        if any(cue in sender for cue in sender_cues):
            reasons.append("Suspicious sender address")
            score += 8
        if any(cue in sender for cue in sender_domain_cues):
            reasons.append("Sender uses suspicious domain")
            score += 10

    # ── Rule 7: Threatening Language ─────────────────────────────────────
    threat_phrases = [
        "your account will be suspended",
        "your account will be closed",
        "your account will be terminated",
        "account will be locked",
        "legal action", "law enforcement",
        "failure to respond", "unauthorized access",
        "we will suspend", "we will close",
        "will be permanently", "will be blocked",
        "police", "arrest", "court",
    ]
    if any(phrase in email_lower for phrase in threat_phrases):
        reasons.append("Threatening language detected")
        score += 15

    # ── Rule 8: Personal Information Request ─────────────────────────────
    pii_phrases = [
        "social security", "ssn", "credit card",
        "bank account", "account number", "routing number",
        "date of birth", "mother's maiden name",
        "tax id", "passport number", "driver's license",
        "personal information", "financial information",
        "billing information",
    ]
    if any(phrase in email_lower for phrase in pii_phrases):
        reasons.append("Request for personal / financial information")
        score += 18

    # ── Rule 9: Grammar & Spelling Hints ─────────────────────────────────
    grammar_hints = [
        "kindly do the needful", "revert back",
        "do the needful", "dear friend",
        "i am prince", "i am a prince",
        "congratulations you have won",
        "you have been selected",
        "you are a winner",
        "claim your prize",
        "million dollars", "million usd",
        "wire transfer",
    ]
    if any(hint in email_lower for hint in grammar_hints):
        reasons.append("Common phishing grammar / phrases")
        score += 12

    # ── Rule 10: Attachment Mentions ─────────────────────────────────────
    attachment_phrases = [
        "see attached", "open the attachment",
        "download the attachment", "attached file",
        "attached document", "open attached",
        ".exe", ".zip", ".scr", ".bat", ".js attachment",
    ]
    if any(phrase in email_lower for phrase in attachment_phrases):
        reasons.append("Suspicious attachment reference")
        score += 10

    # ── Cap score at 100 ─────────────────────────────────────────────────
    score = min(score, 100)

    # ── Determine verdict ────────────────────────────────────────────────
    if score >= 60:
        verdict = "Likely Phishing"
    elif score >= 30:
        verdict = "Suspicious"
    else:
        verdict = "Safe"

    # ── Safety tips ──────────────────────────────────────────────────────
    tips = _generate_tips(reasons)

    return {
        "risk_score": score,
        "verdict": verdict,
        "reasons": reasons,
        "tips": tips,
    }


def _generate_tips(reasons: list[str]) -> list[str]:
    """Generate contextual safety tips based on detected reasons."""
    tips = []

    if any("URL" in r or "url" in r.lower() for r in reasons):
        tips.append("Never click unknown or shortened links in emails.")

    if any("password" in r.lower() for r in reasons):
        tips.append("Legitimate companies never ask for your password via email.")

    if any("otp" in r.lower() or "verification" in r.lower() for r in reasons):
        tips.append("Never share OTPs or verification codes with anyone.")

    if any("personal" in r.lower() or "financial" in r.lower() for r in reasons):
        tips.append("Never share personal or financial information via email.")

    if any("sender" in r.lower() for r in reasons):
        tips.append("Always verify the sender's email address carefully.")

    if any("threatening" in r.lower() for r in reasons):
        tips.append("Legitimate organizations don't threaten customers via email.")

    if any("attachment" in r.lower() for r in reasons):
        tips.append("Don't open attachments from unknown or suspicious senders.")

    # Always-shown tips
    tips.append("Report suspected phishing emails to your IT department.")
    tips.append("When in doubt, contact the company directly through their official website.")

    return tips
