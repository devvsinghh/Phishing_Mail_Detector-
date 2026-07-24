/**
 * Phishing Mail Detector — Frontend Logic
 * Handles form submission via AJAX, character count, and sample email loading.
 */

document.addEventListener("DOMContentLoaded", () => {
    const form = document.getElementById("analyze-form");
    const textarea = document.getElementById("email-text");
    const charCount = document.getElementById("char-count");
    const clearBtn = document.getElementById("clear-btn");

    // ── Character count ──────────────────────────────────────────────
    if (textarea && charCount) {
        const updateCount = () => {
            const len = textarea.value.length;
            charCount.textContent = `${len.toLocaleString()} characters`;
        };
        textarea.addEventListener("input", updateCount);
        updateCount();
    }

    // ── Clear button ─────────────────────────────────────────────────
    if (clearBtn && textarea) {
        clearBtn.addEventListener("click", () => {
            textarea.value = "";
            textarea.focus();
            if (charCount) charCount.textContent = "0 characters";
        });
    }

    // ── Auto-resize textarea ─────────────────────────────────────────
    if (textarea) {
        textarea.addEventListener("input", function () {
            this.style.height = "auto";
            this.style.height = Math.max(240, this.scrollHeight) + "px";
        });
    }

    // ── Sample email button ──────────────────────────────────────────
    const sampleBtn = document.getElementById("sample-btn");
    if (sampleBtn && textarea) {
        sampleBtn.addEventListener("click", () => {
            textarea.value = `From: security-alert@acc0unt-verify.xyz
Subject: ⚠️ URGENT: Your Account Has Been Compromised!

Dear Customer,

We have detected unauthorized access to your account. Your account will be suspended within 24 hours unless you take immediate action.

Click the link below to verify your identity and secure your account:

https://secure-login.account-verify.xyz/auth?user=verify&token=8f3k2

You will need to provide:
- Your current password
- Your one-time verification code (OTP)
- Your date of birth and Social Security Number

Failure to respond will result in permanent account termination and legal action may be taken.

Do not ignore this message. Act now to protect your account.

Sincerely,
Account Security Team
support@acc0unt-verify.xyz`;

            textarea.dispatchEvent(new Event("input"));
            textarea.focus();
        });
    }
});
