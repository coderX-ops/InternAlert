
import re
from urllib.parse import urlparse


# ==========================================
# DOMAIN UTILITIES
# ==========================================

def get_domain(value):
    """Extract and normalize a domain from a URL or email."""

    if not value:
        return ""

    value = value.strip().lower()

    if "@" in value:
        if value.count("@") != 1:
            return ""

        domain = value.rsplit("@", 1)[-1]
    else:
        if not value.startswith(("http://", "https://")):
            value = "https://" + value

        try:
            domain = urlparse(value).hostname or ""
        except ValueError:
            return ""

    domain = domain.strip().rstrip(".")

    if domain.startswith("www."):
        domain = domain[4:]

    return domain


def domains_match(domain1, domain2):
    """Check whether two domains are identical or related subdomains."""

    if not domain1 or not domain2:
        return False

    return (
        domain1 == domain2
        or domain1.endswith("." + domain2)
        or domain2.endswith("." + domain1)
    )


# ==========================================
# NEGATION DETECTION
# ==========================================

def is_negated(description, phrase):
    """
    Avoid flagging explicitly denied statements such as:
    'No registration fee required.'
    'Candidates are not required to pay.'
    """

    matches = list(
        re.finditer(re.escape(phrase), description, re.IGNORECASE)
    )

    if not matches:
        return False

    for match in matches:

        before = description[max(0, match.start() - 60):match.start()]
        after = description[match.end():match.end() + 60]

        negative_before = re.search(
            r"\b(?:no|without|never|not|don't|do not|doesn't|does not)\b"
            r"(?:\W+\w+){0,4}\W*$",
            before,
            re.IGNORECASE
        )

        negative_after = re.search(
            r"^\W*(?:(?:is|are|will be|would be)\W+)?"
            r"(?:not|required|necessary|charged|applicable)\b",
            after,
            re.IGNORECASE
        )

        if not (negative_before or negative_after):
            return False

    return True


def detect_phrases(description, phrases):
    """Return suspicious phrases that are not explicitly negated."""

    return [
        phrase
        for phrase in phrases
        if phrase in description
        and not is_negated(description, phrase)
    ]


# ==========================================
# RISK LEVEL
# ==========================================

def calculate_risk_level(score):

    if score >= 70:
        return "High Risk"

    elif score >= 40:
        return "Medium Risk"

    return "Low Risk"


# ==========================================
# MAIN RISK ANALYSIS ENGINE
# ==========================================

def analyze_risk(company, role, website, email, description):

    score = 5
    reasons = []

    company = (company or "").lower().strip()
    role = (role or "").lower().strip()
    website = (website or "").lower().strip()
    email = (email or "").lower().strip()
    description = (description or "").lower().strip()

    # ======================================
    # 1. PAYMENT AND FINANCIAL FRAUD
    # ======================================

    payment_words = [
        "registration fee",
        "security deposit",
        "pay money",
        "payment required",
        "processing fee",
        "pay ₹",
        "pay rs",
        "deposit money",
        "training fee",
        "refundable deposit",
        "pay to secure",
        "application fee",
        "interview fee",
        "joining fee",
        "pay to get selected",
        "pay for offer letter",
        "internship fee"
    ]

    detected_payment = detect_phrases(
        description,
        payment_words
    )

    if detected_payment:
        score += 40

        reasons.append(
            "Payment-related language detected. "
            "Requests for recruitment, registration or selection "
            "payments are significant warning signs."
        )

    # ======================================
    # 2. UNREALISTIC JOB PROMISES
    # ======================================

    suspicious_words = [
        "guaranteed job",
        "guaranteed selection",
        "guaranteed placement",
        "100% guaranteed placement",
        "earn thousands daily",
        "instant selection",
        "no interview required",
        "guaranteed internship",
        "guaranteed income",
        "job without interview",
        "direct selection guaranteed",
        "work from home and earn lakhs",
        "no skills required high salary",
        "earn money without experience",
        "assured government job"
    ]

    detected_suspicious = detect_phrases(
        description,
        suspicious_words
    )

    if detected_suspicious:
        score += 15

        reasons.append(
            "Unrealistic job or selection promises detected. "
            "Verify placement, salary and selection claims "
            "through the company's official channels."
        )

    # ======================================
    # 3. URGENCY AND PRESSURE TACTICS
    # ======================================

    urgency_words = [
        "limited seats",
        "instant earning",
        "apply immediately",
        "hurry up",
        "last chance",
        "offer expires today",
        "immediate payment required",
        "limited time offer",
        "respond within minutes",
        "register right now",
        "urgent payment",
        "act now or lose",
        "selection closes today"
    ]

    detected_urgency = detect_phrases(
        description,
        urgency_words
    )

    if detected_urgency:
        score += 10

        reasons.append(
            "Urgency and pressure tactics detected. "
            "Scammers may pressure candidates into making "
            "quick decisions without verification."
        )

    # ======================================
    # 4. SENSITIVE INFORMATION REQUESTS
    # ======================================

    sensitive_words = [
        "share your otp",
        "send your otp",
        "provide your otp",
        "share your password",
        "send your password",
        "share your upi pin",
        "provide your upi pin",
        "share your cvv",
        "credit card details",
        "debit card details",
        "bank account password",
        "internet banking password",
        "share your bank details",
        "send your bank details",
        "share your aadhaar",
        "send your aadhaar",
        "share your pan card"
    ]

    detected_sensitive = detect_phrases(
        description,
        sensitive_words
    )

    if detected_sensitive:
        score += 30

        reasons.append(
            "Sensitive personal or financial information is being "
            "requested. Never share OTPs, passwords, UPI PINs or "
            "card security details with recruiters."
        )

    # ======================================
    # 5. SUSPICIOUS SALARY AND STIPEND CLAIMS
    # ======================================

    salary_words = [
        "earn lakhs monthly",
        "earn lakhs per month",
        "earn thousands daily",
        "high income guaranteed",
        "unlimited earning guaranteed",
        "salary without work",
        "get paid without working",
        "huge salary no experience",
        "extremely high stipend guaranteed",
        "easy money daily",
        "passive income guaranteed",
        "earn money by doing nothing"
    ]

    detected_salary = detect_phrases(
        description,
        salary_words
    )

    if detected_salary:
        score += 15

        reasons.append(
            "Unrealistic salary or stipend claims detected. "
            "Check whether the compensation is reasonable "
            "for the role and company."
        )

    # ======================================
    # 6. FAKE INTERVIEW AND SELECTION CLAIMS
    # ======================================

    interview_words = [
        "selected without interview",
        "offer letter without interview",
        "no interview process",
        "selection without assessment",
        "direct joining without interview",
        "offer letter immediately after payment",
        "job offer without any verification"
    ]

    detected_interview = detect_phrases(
        description,
        interview_words
    )

    if detected_interview:
        score += 15

        reasons.append(
            "Unusual interview or selection claims detected. "
            "Verify the recruitment process before accepting "
            "an offer."
        )

    # ======================================
    # 7. RECRUITER COMMUNICATION
    # ======================================

    communication_words = [
        "contact only on whatsapp",
        "whatsapp only recruitment",
        "telegram only recruitment",
        "no official communication",
        "do not contact company",
        "do not call company",
        "contact through personal number only",
        "recruitment through telegram only"
    ]

    detected_communication = detect_phrases(
        description,
        communication_words
    )

    if detected_communication:
        score += 10

        reasons.append(
            "Unusual recruiter communication instructions detected. "
            "Verify the opportunity using the company's official "
            "website or independently verified contact details."
        )

    # ======================================
    # 8. WEBSITE VERIFICATION
    # ======================================

    if not website:

        score += 10

        reasons.append(
            "Company website was not provided."
        )

    elif (
        "example.com" in website
        or ".example" in website
        or "placeholder" in website
    ):

        score += 10

        reasons.append(
            "A placeholder website address was provided."
        )

    else:

        website_domain = get_domain(website)

        if not website_domain:

            score += 10

            reasons.append(
                "The company website address appears invalid."
            )

    # ======================================
    # 9. RECRUITER EMAIL VERIFICATION
    # ======================================

    if not email:

        score += 10

        reasons.append(
            "Recruiter email address was not provided."
        )

    else:

        free_email_providers = [
            "gmail.com",
            "yahoo.com",
            "outlook.com",
            "hotmail.com",
            "rediffmail.com",
            "protonmail.com",
            "proton.me"
        ]

        email_domain = get_domain(email)

        if not email_domain:

            score += 10

            reasons.append(
                "The recruiter email address appears invalid."
            )

        elif email_domain in free_email_providers:

            score += 5

            reasons.append(
                "Recruiter is using a free email provider. "
                "This is not proof of fraud, but the recruiter's "
                "identity should be independently verified."
            )

    # ======================================
    # 10. WEBSITE AND EMAIL DOMAIN MISMATCH
    # ======================================

    if website and email:

        website_domain = get_domain(website)
        email_domain = get_domain(email)

        if (
            website_domain
            and email_domain
            and not domains_match(website_domain, email_domain)
            and email_domain not in [
                "gmail.com",
                "yahoo.com",
                "outlook.com",
                "hotmail.com",
                "rediffmail.com",
                "protonmail.com",
                "proton.me"
            ]
        ):

            score += 15

            reasons.append(
                "Recruiter email domain does not match "
                "the company website. Verify that the recruiter "
                "is officially associated with the company."
            )

    # ======================================
    # 11. JOB DESCRIPTION VALIDATION
    # ======================================

    if not description:

        score += 10

        reasons.append(
            "Job description was not provided."
        )

    elif len(description) < 30:

        score += 5

        reasons.append(
            "The job description contains very little information. "
            "Request clear details about responsibilities, "
            "requirements and compensation."
        )

    # ======================================
    # FINAL SCORE
    # ======================================

    final_score = max(1, min(score, 100))

    return {
        "score": final_score,
        "level": calculate_risk_level(final_score),
        "reasons": reasons
    }


# ==========================================
# OFFER LETTER MISMATCH ANALYSIS
# ==========================================

def adjust_risk_for_offer_mismatches(base_score, mismatches):

    """
    Increase risk score when uploaded offer letter details
    do not match information entered in the form.
    """

    try:
        score = int(base_score)
    except (TypeError, ValueError):
        score = 5

    reasons = []

    mismatch_text = " ".join(
        str(item).lower()
        for item in (mismatches or [])
    )

    # Company mismatch
    if "company" in mismatch_text:

        score += 30

        reasons.append(
            "Company mismatch: The company details in the uploaded "
            "offer letter do not match the submitted company details."
        )

    # Job role mismatch
    if "role" in mismatch_text or "job title" in mismatch_text:

        score += 20

        reasons.append(
            "Job-role mismatch: The role in the uploaded offer letter "
            "does not match the submitted job role."
        )

    # Job description mismatch
    if "description" in mismatch_text:

        score += 15

        reasons.append(
            "Job-description mismatch: The uploaded document "
            "appears inconsistent with the submitted job description."
        )

    final_score = max(1, min(score, 100))

    return {
        "score": final_score,
        "level": calculate_risk_level(final_score),
        "reasons": reasons
    }
