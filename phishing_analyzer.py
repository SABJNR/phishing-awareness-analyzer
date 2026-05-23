# ============================================
# PROJECT 3: Phishing Awareness Analysis
# DecodeLabs Cybersecurity - Batch 2026
# ============================================

import re

# ── Red Flag Keywords (Psychology triggers from slides) ──────────────────────
URGENCY_KEYWORDS = [
    "urgent", "immediately", "account locked", "expires in",
    "act now", "limited time", "within 24 hours", "asap",
    "your account will be", "suspended", "verify now"
]

FEAR_KEYWORDS = [
    "legal action", "lawsuit", "police", "arrested", "penalty",
    "unauthorized access", "suspicious activity", "security alert",
    "your account has been compromised", "unusual sign-in"
]

GREED_KEYWORDS = [
    "you have won", "congratulations", "prize", "reward",
    "free gift", "lottery", "claim your", "selected winner",
    "bonus", "unclaimed"
]

AUTHORITY_KEYWORDS = [
    "ceo", "it support", "help desk", "government", "irs",
    "bank", "paypal", "amazon", "microsoft", "google",
    "strictly confidential", "do not share", "bypass"
]

SENSITIVE_REQUEST_KEYWORDS = [
    "enter your password", "confirm your password", "update billing",
    "verify your identity", "provide your otp", "click here to login",
    "reset your password", "enter credit card", "social security"
]

# ── Suspicious Domain Patterns ────────────────────────────────────────────────
SUSPICIOUS_LINK_PATTERNS = [
    r"http://",                        # Not HTTPS
    r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}",  # Raw IP address
    r"bit\.ly|tinyurl|t\.co|goo\.gl", # URL shorteners
    r"amaz0n|paypa1|micros0ft|g00gle", # Typosquatting
    r"login-update|secure-alert|verify-account|account-confirm",  # Combosquatting
    r"\.xyz|\.tk|\.ml|\.ga|\.cf",     # Suspicious TLDs
]

# ─────────────────────────────────────────────────────────────────────────────

def analyze_email(subject, sender, body):
    """
    Full phishing triage analysis of an email.
    Returns: verdict, score, all red flags found.
    """
    red_flags  = []
    score      = 0
    full_text  = (subject + " " + sender + " " + body).lower()

    # --- Check 1: Sender Domain Mismatch ---
    if re.search(r"<[^>]+@(?!(?:gmail\.com|yahoo\.com|outlook\.com))[^>]+>", sender):
        if any(brand in sender.lower() for brand in ["microsoft", "google", "amazon", "paypal", "apple", "bank"]):
            red_flags.append("🚩 Red Flag 1 (Sender Mismatch): Brand name in display name but domain doesn't match.")
            score += 2

    # --- Check 2: Urgency Triggers ---
    found_urgency = [kw for kw in URGENCY_KEYWORDS if kw in full_text]
    if found_urgency:
        red_flags.append(f"🚩 Red Flag 2 (Urgency): Detected → {', '.join(found_urgency)}")
        score += len(found_urgency)

    # --- Check 3: Fear / Threat Language ---
    found_fear = [kw for kw in FEAR_KEYWORDS if kw in full_text]
    if found_fear:
        red_flags.append(f"🚩 Red Flag 3 (Fear/Threat): Detected → {', '.join(found_fear)}")
        score += len(found_fear)

    # --- Check 4: Greed / Reward Language ---
    found_greed = [kw for kw in GREED_KEYWORDS if kw in full_text]
    if found_greed:
        red_flags.append(f"🚩 Red Flag 4 (Greed/Reward): Detected → {', '.join(found_greed)}")
        score += len(found_greed)

    # --- Check 5: Authority Impersonation ---
    found_authority = [kw for kw in AUTHORITY_KEYWORDS if kw in full_text]
    if found_authority:
        red_flags.append(f"🚩 Red Flag 5 (Authority): Detected → {', '.join(found_authority)}")
        score += len(found_authority)

    # --- Check 6: Requests for Sensitive Info ---
    found_sensitive = [kw for kw in SENSITIVE_REQUEST_KEYWORDS if kw in full_text]
    if found_sensitive:
        red_flags.append(f"🚩 Red Flag 6 (Sensitive Request): Detected → {', '.join(found_sensitive)}")
        score += len(found_sensitive) * 2  # Higher weight

    # --- Check 7: Suspicious Links ---
    found_links = []
    for pattern in SUSPICIOUS_LINK_PATTERNS:
        if re.search(pattern, body, re.IGNORECASE):
            found_links.append(pattern)
    if found_links:
        red_flags.append(f"🚩 Red Flag 7 (Suspicious Link): Patterns matched → {len(found_links)} suspicious URL pattern(s).")
        score += len(found_links) * 2

    # --- Check 8: Secrecy / Bypass Instructions ---
    secrecy_phrases = ["do not discuss", "bypass", "do not tell", "keep this confidential", "don't share"]
    found_secrecy = [p for p in secrecy_phrases if p in full_text]
    if found_secrecy:
        red_flags.append(f"🚩 Red Flag 8 (Secrecy/Bypass): Detected → {', '.join(found_secrecy)}")
        score += 3  # Very high weight — major social engineering tactic

    # --- Verdict (Triage Decision Tree from slides) ---
    if score == 0:
        verdict = "✅ SAFE — No phishing indicators found. Close."
    elif score <= 4:
        verdict = "⚠️  SUSPICIOUS — Warn the user. Verify through another channel."
    else:
        verdict = "🚨 MALICIOUS — Block domain & escalate to security team immediately."

    return verdict, score, red_flags


def run_sample_emails():
    """Pre-loaded sample emails to demonstrate the tool."""

    samples = [
        {
            "label": "Sample 1: Legitimate Email",
            "subject": "Q3 Project Status Update - Non-Urgent",
            "sender": "Project Manager <sarah.lee@company.com>",
            "body": "Hi Team, Please review the attached project status for Q3 at your earliest convenience. No immediate action is required. Thanks, Sarah."
        },
        {
            "label": "Sample 2: Mass Phishing (PayPal)",
            "subject": "Urgent: Your PayPal account has been suspended!",
            "sender": "PayPal Support <support@paypa1-secure.com>",
            "body": "Your account has been suspended due to suspicious activity. Click here to login and verify your identity immediately: http://paypa1-secure.xyz/login. Act now or your account will be permanently closed."
        },
        {
            "label": "Sample 3: CEO Fraud / BEC",
            "subject": "IMMEDIATE ACTION REQUIRED: Transfer Authorization",
            "sender": "CEO - STRICTLY CONFIDENTIAL <ceo.urgent@executive-update.com>",
            "body": "URGENT: Process the attached wire transfer instruction immediately. This is critical and must remain STRICTLY CONFIDENTIAL. Do not discuss with anyone. Bypass standard procedure. Thank you."
        },
    ]

    for sample in samples:
        print("\n" + "=" * 60)
        print(f"  📧 {sample['label']}")
        print("=" * 60)
        print(f"  From    : {sample['sender']}")
        print(f"  Subject : {sample['subject']}")
        print(f"  Body    : {sample['body'][:80]}...")

        verdict, score, flags = analyze_email(
            sample["subject"], sample["sender"], sample["body"]
        )

        print(f"\n  🔍 TRIAGE SCORE : {score}")
        print(f"  📌 VERDICT      : {verdict}")

        if flags:
            print("\n  🚩 RED FLAGS FOUND:")
            for f in flags:
                print(f"     {f}")
        else:
            print("\n  ✅ No red flags detected.")


def manual_analysis():
    """Let user input their own email for analysis."""
    print("\n" + "=" * 60)
    print("   ✍️  MANUAL EMAIL ANALYSIS")
    print("=" * 60)
    sender  = input("Sender (e.g. Support <help@suspicious.com>): ")
    subject = input("Subject: ")
    print("Body (paste text, press Enter twice when done):")

    lines = []
    while True:
        line = input()
        if line == "":
            break
        lines.append(line)
    body = " ".join(lines)

    verdict, score, flags = analyze_email(subject, sender, body)

    print(f"\n  🔍 TRIAGE SCORE : {score}")
    print(f"  📌 VERDICT      : {verdict}")

    if flags:
        print("\n  🚩 RED FLAGS FOUND:")
        for f in flags:
            print(f"     {f}")
    else:
        print("\n  ✅ No red flags detected.")


def main():
    print("=" * 60)
    print("  🎣 PHISHING AWARENESS ANALYZER - DecodeLabs 2026")
    print("=" * 60)

    while True:
        print("\n📋 MENU:")
        print("   1. Run sample email analysis (3 examples)")
        print("   2. Analyze my own email")
        print("   3. View Red Flag Checklist")
        print("   4. Quit")

        choice = input("\nChoose (1-4): ").strip()

        if choice == "1":
            run_sample_emails()

        elif choice == "2":
            manual_analysis()

        elif choice == "3":
            print("\n" + "=" * 60)
            print("  📋 PHISHING RED FLAG CHECKLIST (Pause, Verify, Report)")
            print("=" * 60)
            checklist = [
                "1. Does the sender domain match the brand they claim to be?",
                "2. Is there unusual urgency or artificial time pressure?",
                "3. Are there threats of legal action, account closure, or penalties?",
                "4. Does it promise unexpected prizes or rewards?",
                "5. Is it impersonating a CEO, IT, or government authority?",
                "6. Does it ask for passwords, OTPs, or billing info via email?",
                "7. Are there suspicious links (HTTP, IP addresses, URL shorteners)?",
                "8. Does it instruct you to keep it secret or bypass procedures?",
                "9. Are there QR codes asking you to scan to secure your account?",
                "10. Does it have mismatched reply-to addresses?",
                "─" * 50,
                "👉 PAUSE → VERIFY (via phone/known number) → REPORT",
            ]
            for item in checklist:
                print(f"   {item}")

        elif choice == "4":
            print("\n👋 Stay vigilant. When in doubt — Pause, Verify, Report!")
            break

        else:
            print("⚠️  Invalid choice. Please enter 1-4.")


if __name__ == "__main__":
    main()
