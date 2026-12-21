
import re
from urllib.parse import urlparse


def get_domain(value):
    """Extract domain from website URL or email."""

    if not value:
        return ""

    value = value.strip().lower()

    if "@" in value:
        return value.split("@")[-1]

    if not value.startswith(("http://", "https://")):
        value = "https://" + value

    return urlparse(value).netloc.replace("www.", "")


def is_negated(description, phrase):
    """
    Detect whether a payment phrase is being denied.

    Examples:
    No registration fee required.
    No security deposit.
    Registration fee is not required.
    We do not charge a registration fee.
    """

    for match in re.finditer(re.escape(phrase), description):

        before = description[max(0, match.start() - 60):match.start()]
        after = description[match.end():match.end() + 60]

        # Negative words appearing before the payment phrase
        negative_before = re.search(
            r"\b(?:no|without|never|not|don't|do not|doesn't|does not)\b"
            r"(?:\W+\w+){0,4}\W*$",
            before
        )

        # Negative statements appearing after the payment phrase
        negative_after = re.search(
            r"^\W*(?:(?:is|are|will be|would be)\W+)?"
            r"(?:not|required|necessary|charged|applicable)\b",
            after
        )

        if negative_before or negative_after:
            return True

    return False


def analyze_risk(company, role, website, email, description):

    score = 5
    reasons = []

    # Convert inputs to lowercase
    company = (company or "").lower().strip()
    role = (role or "").lower().strip()
    website = (website or "").lower().strip()
    email = (email or "").lower().strip()
    description = (description or "").lower().strip()

    # 1. Payment detection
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
        "pay to secure"
    ]

    detected_payment = [
        word for word in payment_words
        if word in description
        and not is_negated(description, word)
    ]

    if detected_payment:

        score += 40

        reasons.append(
            "Payment-related language detected. "
            "Legitimate internships generally should not require "
            "candidates to pay recruitment or selection fees."
        )

    # 2. Suspicious promises
    suspicious_words = [
        "guaranteed job",
        "guaranteed selection",
        "guaranteed placement",
        "100% guaranteed placement",
        "earn thousands daily",
        "instant selection",
        "no interview required"
    ]

    detected_suspicious = [
        word for word in suspicious_words
        if word in description
    ]

    if detected_suspicious:

        score += 15

        reasons.append(
            "Unrealistic job promises detected. "
            "Verify selection and placement claims independently."
        )

    # 3. Urgency detection
    urgency_words = [
        "limited seats",
        "instant earning"
    ]

    detected_urgency = [
        word for word in urgency_words
        if word in description
    ]

    if detected_urgency:

        score += 10

        reasons.append(
            "Urgency-related language detected. "
            "Be careful of opportunities pressuring you to act quickly."
        )

    # 4. Website verification
    if not website:

        score += 10

        reasons.append(
            "Company website was not provided."
        )

    elif "example.com" in website:

        score += 10

        reasons.append(
            "A placeholder website address was provided."
        )

    # 5. Recruiter email verification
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
            "rediffmail.com"
        ]

        email_domain = get_domain(email)

        if email_domain in free_email_providers:

            score += 5

            reasons.append(
                "Recruiter is using a free email provider. "
                "Verify the recruiter's identity independently."
            )

    # 6. Website and email domain mismatch
    if website and email:

        website_domain = get_domain(website)
        email_domain = get_domain(email)

        if (
            website_domain
            and email_domain
            and website_domain != email_domain
            and not website_domain.endswith("." + email_domain)
            and not email_domain.endswith("." + website_domain)
        ):

            score += 15

            reasons.append(
                "Recruiter email domain does not match "
                "the company website."
            )

    # 7. Job description validation
    if not description:

        score += 10

        reasons.append(
            "Job description was not provided."
        )

    # Keep score between 1 and 100
    score = max(1, min(score, 100))

    # Determine risk level
    if score >= 70:
        level = "High Risk"

    elif score >= 40:
        level = "Medium Risk"

    else:
        level = "Low Risk"

    return {
        "score": score,
        "level": level,
        "reasons": reasons
    }
