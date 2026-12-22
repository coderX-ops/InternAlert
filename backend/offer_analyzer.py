
import re
from difflib import SequenceMatcher
from pypdf import PdfReader


# ==========================================
# TEXT NORMALIZATION
# ==========================================

def normalize_text(value):
    value = (value or "").lower()
    value = re.sub(r"[^a-z0-9]+", " ", value)
    return re.sub(r"\s+", " ", value).strip()


def similarity_score(first, second):
    first = normalize_text(first)
    second = normalize_text(second)

    if not first or not second:
        return 0

    return SequenceMatcher(None, first, second).ratio()


def important_words(value):
    ignored_words = {
        "pvt", "private", "limited", "ltd",
        "company", "solutions", "solution",
        "the", "and", "for", "of", "in",
        "intern", "internship"
    }

    words = set(normalize_text(value).split())

    return {
        word for word in words
        if len(word) > 2 and word not in ignored_words
    }


def matches_in_document(value, document):
    value = normalize_text(value)
    document = normalize_text(document)

    if not value or not document:
        return True

    if value in document:
        return True

    words = important_words(value)

    if not words:
        return True

    matched_words = sum(
        1 for word in words if word in document
    )

    return matched_words / len(words) >= 0.75


# ==========================================
# OFFER LETTER ANALYZER
# ==========================================

def analyze_offer_letter(
    file,
    company_name="",
    role="",
    description=""
):

    warnings = []
    mismatches = []
    extracted_text = ""

    try:

        # 1. Extract PDF text

        reader = PdfReader(file)

        if reader.is_encrypted:
            raise ValueError("Encrypted PDF cannot be analyzed.")

        for page in reader.pages:

            page_text = page.extract_text()

            if page_text:
                extracted_text += page_text + "\n"

        if not extracted_text.strip():

            return {
                "success": False,
                "text": "",
                "warnings": [
                    "No readable text was found in the PDF. "
                    "The document may be scanned or image-based."
                ],
                "mismatches": []
            }

        text = normalize_text(extracted_text)

        # ======================================
        # 2. PAYMENT FRAUD DETECTION
        # ======================================

        payment_keywords = [
            "registration fee",
            "security deposit",
            "processing fee",
            "training fee",
            "document verification fee",
            "refundable deposit",
            "pay to secure",
            "payment required",
            "pay money",
            "deposit money",
            "joining fee",
            "interview fee",
            "application fee",
            "refundable security deposit"
        ]

        for keyword in payment_keywords:

            if normalize_text(keyword) in text:

                warnings.append(
                    f"Payment warning detected: '{keyword}'"
                )

        # ======================================
        # 3. SUSPICIOUS SELECTION PROMISES
        # ======================================

        suspicious_keywords = [
            "guaranteed placement",
            "guarantee placement",
            "guaranteed job",
            "guarantee job",
            "guaranteed selection",
            "guarantee selection",
            "100% guaranteed job",
            "no interview required",
            "no interview is required",
            "instant selection",
            "instant earning",
            "direct selection without interview"
        ]

        for keyword in suspicious_keywords:

            if normalize_text(keyword) in text:

                warnings.append(
                    f"Suspicious promise detected: '{keyword}'"
                )

        # ======================================
        # 4. URGENCY DETECTION
        # ======================================

        urgency_keywords = [
            "limited seats",
            "limited vacancies",
            "apply immediately",
            "urgent hiring",
            "within 6 hours",
            "within 12 hours",
            "within 24 hours",
            "avoid cancellation",
            "offer will be cancelled",
            "complete the process quickly"
        ]

        for keyword in urgency_keywords:

            if normalize_text(keyword) in text:

                warnings.append(
                    f"Urgency warning detected: '{keyword}'"
                )

        # ======================================
        # 5. PERSONAL INFORMATION REQUESTS
        # ======================================

        sensitive_keywords = [
            "aadhaar card",
            "aadhar card",
            "pan card",
            "bank details",
            "bank account details",
            "otp",
            "password",
            "debit card details",
            "credit card details",
            "payment receipt"
        ]

        for keyword in sensitive_keywords:

            if normalize_text(keyword) in text:

                warnings.append(
                    f"Sensitive information request detected: "
                    f"'{keyword}'"
                )

        # ======================================
        # 6. COMPANY NAME CROSS-VERIFICATION
        # ======================================

        if company_name:

            if not matches_in_document(
                company_name,
                extracted_text
            ):

                mismatches.append(
                    "Company name mismatch: The company name "
                    "entered in the form could not be found "
                    "in the uploaded offer letter."
                )

        # ======================================
        # 7. JOB ROLE CROSS-VERIFICATION
        # ======================================

        if role:

            if not matches_in_document(
                role,
                extracted_text
            ):

                mismatches.append(
                    "Job role mismatch: The job role entered "
                    "in the form could not be found in the "
                    "uploaded offer letter."
                )

        # ======================================
        # 8. JOB DESCRIPTION CROSS-VERIFICATION
        # ======================================

        if description and extracted_text:

            description_words = important_words(description)

            document_words = important_words(extracted_text)

            if description_words:

                common_words = (
                    description_words & document_words
                )

                coverage = (
                    len(common_words) / len(description_words)
                )

                # Only flag very low overlap.
                # This is a basic text comparison, not semantic AI.

                if len(description_words) >= 8 and coverage < 0.10:

                    mismatches.append(
                        "Job description inconsistency: Very few "
                        "important words from the entered job "
                        "description appear in the offer letter. "
                        "Please manually verify both documents."
                    )

        # ======================================
        # 9. ADD MISMATCHES TO WARNINGS
        # ======================================

        warnings.extend(mismatches)

        # ======================================
        # 10. NO WARNING FOUND
        # ======================================

        if not warnings:

            warnings.append(
                "No predefined warning phrases or obvious "
                "form-to-document mismatches were detected. "
                "This does not prove the offer is genuine."
            )

        return {
            "success": True,
            "text": extracted_text,
            "warnings": warnings,
            "mismatches": mismatches
        }

    except Exception as error:

        print("PDF ANALYSIS ERROR:", str(error))

        return {
            "success": False,
            "text": "",
            "warnings": [
                "Unable to analyze PDF. Please upload a valid, "
                "text-readable PDF file."
            ],
            "mismatches": []
        }
