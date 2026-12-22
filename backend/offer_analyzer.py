
import re
from difflib import SequenceMatcher
from pypdf import PdfReader


# ==========================================
# PDF SECURITY LIMITS
# ==========================================

MAX_PDF_PAGES = 20
MAX_EXTRACTED_TEXT_BYTES = 1_000_000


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
# ERROR RESPONSE
# ==========================================

def error_response(message):
    return {
        "success": False,
        "text": "",
        "warnings": [message],
        "mismatches": []
    }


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

        # 1. Read PDF safely

        reader = PdfReader(file, strict=False)

        # 2. Reject encrypted PDFs

        if reader.is_encrypted:
            return error_response(
                "This PDF is password-protected or encrypted. "
                "Please upload an accessible PDF."
            )

        # 3. Check page limit

        page_count = len(reader.pages)

        if page_count > MAX_PDF_PAGES:
            return error_response(
                f"PDF exceeds the maximum limit of "
                f"{MAX_PDF_PAGES} pages. Please upload a shorter document."
            )

        # 4. Extract text with size limit

        extracted_parts = []
        extracted_bytes = 0

        for page in reader.pages:

            page_text = page.extract_text() or ""

            page_bytes = len(page_text.encode("utf-8"))

            if extracted_bytes + page_bytes > MAX_EXTRACTED_TEXT_BYTES:
                return error_response(
                    "The extracted PDF text exceeds the maximum "
                    "allowed size of 1 MB. Please upload a smaller document."
                )

            extracted_parts.append(page_text)
            extracted_bytes += page_bytes

        extracted_text = "\n".join(extracted_parts)

        if not extracted_text.strip():
            return error_response(
                "No readable text was found in the PDF. "
                "The document may be scanned or image-based."
            )

        text = normalize_text(extracted_text)

        # 5. Payment detection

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

        # 6. Suspicious selection promises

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

        # 7. Urgency detection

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

        # 8. Personal information requests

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
                    f"Sensitive information request detected: '{keyword}'"
                )

        # 9. Company name cross-verification

        if company_name:
            if not matches_in_document(company_name, extracted_text):
                mismatches.append(
                    "Company name mismatch: The company name "
                    "entered in the form could not be found "
                    "in the uploaded offer letter."
                )

        # 10. Job role cross-verification

        if role:
            if not matches_in_document(role, extracted_text):
                mismatches.append(
                    "Job role mismatch: The job role entered "
                    "in the form could not be found in the "
                    "uploaded offer letter."
                )

        # 11. Job description cross-verification

        if description and extracted_text:

            description_words = important_words(description)
            document_words = important_words(extracted_text)

            if description_words:

                common_words = description_words & document_words

                coverage = (
                    len(common_words) / len(description_words)
                )

                if len(description_words) >= 8 and coverage < 0.10:
                    mismatches.append(
                        "Job description inconsistency: Very few "
                        "important words from the entered job "
                        "description appear in the offer letter. "
                        "Please manually verify both documents."
                    )

        # 12. Add mismatches to warnings

        warnings.extend(mismatches)

        # 13. No warning found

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

        print(
            "PDF ANALYSIS ERROR:",
            type(error).__name__,
            str(error)
        )

        return error_response(
            "Unable to analyze PDF. Please upload a valid, "
            "text-readable PDF file."
        )
