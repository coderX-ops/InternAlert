
import os
import re
from urllib.parse import urlparse

from werkzeug.utils import secure_filename
from flask import Flask, render_template, request
from flask_wtf.csrf import CSRFProtect

from risk_engine import (
    analyze_risk,
    adjust_risk_for_offer_mismatches
)

from database import (
    init_db,
    save_scan,
    get_history,
    get_dashboard_stats
)

from offer_analyzer import analyze_offer_letter


# ==========================================
# FLASK CONFIGURATION
# ==========================================

app = Flask(
    __name__,
    template_folder="../templates",
    static_folder="../static"
)

app.config["SECRET_KEY"] = (
    os.environ.get("SECRET_KEY")
    or "internalert-local-development-key"
)

app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024
app.config["MAX_FORM_MEMORY_SIZE"] = 64 * 1024
app.config["MAX_FORM_PARTS"] = 20

csrf = CSRFProtect(app)

init_db()


# ==========================================
# SECURITY HEADERS
# ==========================================

@app.after_request
def add_security_headers(response):

    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"

    response.headers["Referrer-Policy"] = (
        "strict-origin-when-cross-origin"
    )

    response.headers["Permissions-Policy"] = (
        "camera=(), microphone=(), geolocation=()"
    )

    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"

    return response


# ==========================================
# HOME PAGE
# ==========================================

@app.route("/")
def home():

    return render_template("index.html")


# ==========================================
# DASHBOARD
# ==========================================

@app.route("/dashboard")
def dashboard():

    stats = get_dashboard_stats()

    return render_template(
        "dashboard.html",
        stats=stats
    )


# ==========================================
# INTERNSHIP ANALYSIS
# ==========================================

@app.route("/analyze", methods=["GET", "POST"])
def analyze():

    if request.method == "POST":

        company = request.form.get(
            "company_name", ""
        ).strip()

        role = request.form.get(
            "role", ""
        ).strip()

        website = request.form.get(
            "website", ""
        ).strip()

        email = request.form.get(
            "recruiter_email", ""
        ).strip()

        description = request.form.get(
            "job_description", ""
        ).strip()

        # ======================================
        # REQUIRED FIELD VALIDATION
        # ======================================

        required_fields = {
            "Company name": company,
            "Job role": role,
            "Job description": description
        }

        for field_name, value in required_fields.items():

            if not value:

                return render_template(
                    "analyze.html",
                    error=f"{field_name} is required."
                ), 400

        # ======================================
        # LENGTH VALIDATION
        # ======================================

        if len(company) > 120 or len(role) > 120:

            return render_template(
                "analyze.html",
                error=(
                    "Company name and job role "
                    "must be under 120 characters."
                )
            ), 400

        if len(website) > 300 or len(email) > 254:

            return render_template(
                "analyze.html",
                error="Website or email address is too long."
            ), 400

        if len(description) > 5000:

            return render_template(
                "analyze.html",
                error="Job description must be under 5000 characters."
            ), 400

        # ======================================
        # EMAIL VALIDATION
        # ======================================

        if email:

            email_pattern = (
                r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$"
            )

            if not re.fullmatch(email_pattern, email):

                return render_template(
                    "analyze.html",
                    error="Please enter a valid recruiter email address."
                ), 400

        # ======================================
        # WEBSITE VALIDATION
        # ======================================

        if website:

            website_to_check = website

            if "://" not in website_to_check:
                website_to_check = "https://" + website_to_check

            try:

                parsed_url = urlparse(website_to_check)
                hostname = parsed_url.hostname

                if (
                    parsed_url.scheme not in ("http", "https")
                    or not hostname
                    or "." not in hostname
                    or hostname.startswith(".")
                    or hostname.endswith(".")
                    or any(char.isspace() for char in website)
                    or parsed_url.username
                    or parsed_url.password
                    or len(hostname) > 253
                    or not re.fullmatch(
                        r"[A-Za-z0-9.-]+",
                        hostname
                    )
                    or ".." in hostname
                    or any(
                        not label
                        or len(label) > 63
                        or label.startswith("-")
                        or label.endswith("-")
                        for label in hostname.split(".")
                    )
                ):

                    return render_template(
                        "analyze.html",
                        error="Please enter a valid company website."
                    ), 400

            except ValueError:

                return render_template(
                    "analyze.html",
                    error="Please enter a valid company website."
                ), 400

        # ======================================
        # INITIAL RISK ANALYSIS
        # ======================================

        result = analyze_risk(
            company,
            role,
            website,
            email,
            description
        )

        # Store original score and reasons.
        # These will be updated if PDF mismatches are detected.

        final_score = result["score"]
        final_level = result["level"]
        final_reasons = list(result["reasons"])

        # ======================================
        # PDF ANALYSIS VARIABLES
        # ======================================

        offer_warnings = []
        offer_text = ""
        offer_mismatches = []

        uploaded_file = request.files.get("offer_letter")

        # ======================================
        # PDF VALIDATION AND CROSS-VERIFICATION
        # ======================================

        if uploaded_file and uploaded_file.filename:

            safe_filename = secure_filename(
                uploaded_file.filename
            )

            if not safe_filename.lower().endswith(".pdf"):

                offer_warnings = [
                    "Please upload a PDF file only."
                ]

            else:

                file_header = uploaded_file.stream.read(5)
                uploaded_file.stream.seek(0)

                if file_header != b"%PDF-":

                    offer_warnings = [
                        "Invalid PDF file. Please upload a genuine PDF."
                    ]

                else:

                    offer_result = analyze_offer_letter(
                        uploaded_file,
                        company_name=company,
                        role=role,
                        description=description
                    )

                    if offer_result["success"]:

                        offer_warnings = offer_result["warnings"]

                        offer_text = offer_result["text"]

                        offer_mismatches = offer_result.get(
                            "mismatches", []
                        )

                        # ==================================
                        # APPLY MISMATCH RISK ADJUSTMENT
                        # ==================================

                        if offer_mismatches:

                            adjusted_result = (
                                adjust_risk_for_offer_mismatches(
                                    final_score,
                                    offer_mismatches
                                )
                            )

                            final_score = adjusted_result["score"]

                            final_level = adjusted_result["level"]

                            final_reasons.extend(
                                adjusted_result["reasons"]
                            )

                    else:

                        offer_warnings = offer_result["warnings"]

        # ======================================
        # SAVE FINAL SCAN RESULT
        # ======================================

        # Save the adjusted score, not the original score.

        save_scan(
            company,
            role,
            website,
            email,
            description,
            final_score,
            final_level
        )

        # ======================================
        # DISPLAY RESULT
        # ======================================

        return render_template(
            "result.html",
            company=company,
            role=role,
            website=website,
            email=email,
            description=description,
            score=final_score,
            level=final_level,
            reasons=final_reasons,
            offer_warnings=offer_warnings,
            offer_text=offer_text,
            offer_mismatches=offer_mismatches
        )

    return render_template("analyze.html")


# ==========================================
# FILE SIZE ERROR HANDLER
# ==========================================

@app.errorhandler(413)
def file_too_large(error):

    return render_template(
        "analyze.html",
        error=(
            "File is too large. "
            "Please upload a PDF smaller than 5 MB."
        )
    ), 413


# ==========================================
# SERVER ERROR HANDLER
# ==========================================

@app.errorhandler(500)
def internal_server_error(error):

    return """
    <!DOCTYPE html>
    <html>
    <head>
        <title>InternAlert - Server Error</title>
    </head>

    <body style="
        background: #0b1220;
        color: white;
        font-family: Arial;
        text-align: center;
        padding: 80px 20px;
    ">

        <h1>Something went wrong!</h1>

        <p>
            InternAlert encountered an unexpected error.
        </p>

        <a href="/" style="color: #60a5fa;">
            Return to Home
        </a>

    </body>
    </html>
    """, 500


# ==========================================
# SCAN HISTORY
# ==========================================

@app.route("/history")
def history():

    records = get_history()

    return render_template(
        "history.html",
        history=records
    )


# ==========================================
# RUN APPLICATION
# ==========================================

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
