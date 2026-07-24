"""
Phishing Mail Detector - Flask Web Application
A web app that analyzes emails for phishing indicators using rule-based detection.
"""

from flask import Flask, render_template, request, jsonify
from detector import analyze_email

app = Flask(__name__)


@app.route("/")
def index():
    """Render the main email input page."""
    return render_template("index.html")


@app.route("/analyze", methods=["POST"])
def analyze():
    """
    Analyze the submitted email text.
    Accepts both form submissions and JSON API requests.
    """
    # Support JSON requests (from fetch/AJAX)
    if request.is_json:
        data = request.get_json()
        email_text = data.get("email_text", "")
    else:
        email_text = request.form.get("email_text", "")

    result = analyze_email(email_text)

    # If it's an AJAX/JSON request, return JSON
    if request.is_json:
        return jsonify(result)

    # Otherwise render the result template
    return render_template("result.html", result=result, email_text=email_text)


if __name__ == "__main__":
    app.run(debug=True, port=5000)
