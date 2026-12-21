
import re
from pypdf import PdfReader


def analyze_offer_letter(file):

    warnings = []
    extracted_text = ""

    try:
        # 1. Extract text from PDF
        reader = PdfReader(file)

        for page in reader.pages:
            page_text = page.extract_text()

            if page_text:
                extracted_text += page_text + "\n"

        # 2. Normalize extracted text
        text = extracted_text.lower()
        text = re.sub(r"\s+", " ", text)

        # 3. Payment warning detection
        payment_keywords = [
            "registration fee",
            "security deposit",
            "processing fee",
            "training fee",
            "pay to secure",
            "payment required",
            "refundable deposit",
            "pay money",
            "deposit money"
        ]

        for keyword in payment_keywords:
            if keyword in text:
                warnings.append(
                    f"Payment warning detected: '{keyword}'"
                )

        # 4. Suspicious promise detection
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
            "instant earning"
        ]

        for keyword in suspicious_keywords:
            if keyword in text:
                warnings.append(
                    f"Suspicious promise detected: '{keyword}'"
                )

        # 5. Urgency detection
        urgency_keywords = [
            "limited seats",
            "limited vacancies",
            "apply immediately",
            "urgent hiring"
        ]

        for keyword in urgency_keywords:
            if keyword in text:
                warnings.append(
                    f"Urgency warning detected: '{keyword}'"
                )

        # 6. No warning found
        if not warnings:
            warnings.append(
                "No predefined warning phrases were detected. "
                "This does not prove the offer is genuine."
            )

        return {
            "success": True,
            "text": extracted_text,
            "warnings": warnings
        }

    except Exception as error:

        print("PDF ANALYSIS ERROR:", str(error))

        return {
            "success": False,
            "text": "",
            "warnings": [
                "Unable to analyze PDF. Please upload a valid, "
                "text-readable PDF file."
            ]
        }
