
import os
import re
import smtplib
import ssl

from email.message import EmailMessage
from urllib.parse import urlparse
from functools import wraps
from datetime import timedelta, datetime, timezone

from dotenv import load_dotenv
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    flash,
    session
)

from flask_wtf.csrf import CSRFProtect

from risk_engine import (
    analyze_risk,
    adjust_risk_for_offer_mismatches
)

from database import (
    init_db,
    save_scan,
    get_history,
    get_dashboard_stats,
    get_user_by_id,
    get_user_by_email,
    get_all_admins,
    create_user,
    set_admin_status,
    get_all_students,
    get_student_by_id,
    get_student_count,
    set_student_status,
    get_password_reset
)

from offer_analyzer import analyze_offer_letter

from auth import (
    authenticate_user,
    validate_email,
    validate_password,
    prepare_student_registration,
    save_student_registration,
    prepare_resend_otp,
    verify_student_email,
    prepare_password_reset,
    prepare_password_reset_resend,
    verify_password_reset_otp,
    reset_user_password
)


# ==========================================
# LOAD ENVIRONMENT VARIABLES
# ==========================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_DIR = os.path.dirname(BASE_DIR)

load_dotenv(
    os.path.join(PROJECT_DIR, ".env"),
    override=False
)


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
app.config["MAX_FORM_MEMORY_SIZE"] = 1 * 1024 * 1024
app.config["MAX_FORM_PARTS"] = 20

app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = bool(
    os.environ.get("RENDER")
)

app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(days=7)

csrf = CSRFProtect(app)

init_db()


# ==========================================
# SEND REGISTRATION OTP EMAIL
# ==========================================

def send_otp_email(recipient, otp):

    mail_username = os.environ.get(
        "MAIL_USERNAME", ""
    ).strip()

    mail_password = os.environ.get(
        "MAIL_APP_PASSWORD", ""
    ).replace(" ", "").strip()

    if not mail_username or not mail_password:
        raise RuntimeError(
            "Email configuration is missing. "
            "Check MAIL_USERNAME and MAIL_APP_PASSWORD."
        )

    message = EmailMessage()

    message["Subject"] = "Verify your InternAlert email"
    message["From"] = mail_username
    message["To"] = recipient

    message.set_content(
        f"""
Hello,

Thank you for registering with InternAlert.

Your email verification code is:

{otp}

This code will expire in 10 minutes.

If you did not request this verification, you can ignore this email.

Regards,
InternAlert Team
"""
    )

    context = ssl.create_default_context()

    with smtplib.SMTP_SSL(
        "smtp.gmail.com",
        465,
        context=context,
        timeout=30
    ) as smtp:

        smtp.login(mail_username, mail_password)
        smtp.send_message(message)


# ==========================================
# SEND PASSWORD RESET OTP EMAIL
# ==========================================

def send_password_reset_email(recipient, otp):

    mail_username = os.environ.get(
        "MAIL_USERNAME", ""
    ).strip()

    mail_password = os.environ.get(
        "MAIL_APP_PASSWORD", ""
    ).replace(" ", "").strip()

    if not mail_username or not mail_password:
        raise RuntimeError(
            "Email configuration is missing."
        )

    message = EmailMessage()

    message["Subject"] = "InternAlert Password Reset Code"
    message["From"] = mail_username
    message["To"] = recipient

    message.set_content(
        f"""
Hello,

We received a request to reset your InternAlert password.

Your password reset verification code is:

{otp}

This code will expire in 10 minutes.

You have a maximum of 5 attempts to enter the correct code.

If you did not request a password reset, please ignore this email.
Your existing password will remain unchanged.

Regards,
InternAlert Team
"""
    )

    context = ssl.create_default_context()

    with smtplib.SMTP_SSL(
        "smtp.gmail.com",
        465,
        context=context,
        timeout=30
    ) as smtp:

        smtp.login(mail_username, mail_password)
        smtp.send_message(message)


# ==========================================
# PASSWORD RESET SESSION HELPERS
# ==========================================

def clear_password_reset_session():

    session.pop("password_reset_email", None)
    session.pop("password_reset_verified_at", None)


def password_reset_session_is_verified():

    email = session.get("password_reset_email")
    verified_at = session.get("password_reset_verified_at")

    if not email or not verified_at:
        return False

    try:

        verified_time = datetime.fromisoformat(
            verified_at
        )

        if verified_time.tzinfo is None:
            verified_time = verified_time.replace(
                tzinfo=timezone.utc
            )

        elapsed = (
            datetime.now(timezone.utc) - verified_time
        ).total_seconds()

        if elapsed > 600 or elapsed < 0:
            clear_password_reset_session()
            return False

        pending = get_password_reset(email)

        if not pending:
            clear_password_reset_session()
            return False

        return True

    except Exception:

        clear_password_reset_session()
        return False


# ==========================================
# CHECK CURRENT USER ACCOUNT
# ==========================================

def get_current_user():

    user_id = session.get("user_id")

    if not user_id:
        return None

    user = get_user_by_id(user_id)

    if not user or not user["is_active"]:
        session.clear()
        return None

    return user


# ==========================================
# LOGIN REQUIRED
# ==========================================

def login_required(function):

    @wraps(function)
    def wrapper(*args, **kwargs):

        user = get_current_user()

        if not user:
            flash("Please login to continue.")
            return redirect(url_for("login"))

        return function(*args, **kwargs)

    return wrapper


# ==========================================
# ADMIN ACCESS REQUIRED
# ==========================================

def admin_required(function):

    @wraps(function)
    def wrapper(*args, **kwargs):

        user = get_current_user()

        if not user:
            flash("Please login to continue.")
            return redirect(url_for("login"))

        if user["role"] != "admin":
            flash("You do not have permission to access this page.")
            return redirect(url_for("dashboard"))

        return function(*args, **kwargs)

    return wrapper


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
# STUDENT REGISTRATION
# ==========================================

@app.route("/register", methods=["GET", "POST"])
def register():

    if "user_id" in session:

        user = get_current_user()

        if user:
            if user["role"] == "admin":
                return redirect(url_for("admin_dashboard"))

            return redirect(url_for("dashboard"))

    if request.method == "POST":

        email = request.form.get(
            "email", ""
        ).strip().lower()

        password = request.form.get(
            "password", ""
        )

        success, message, data = prepare_student_registration(
            email,
            password
        )

        if not success:
            flash(message)
            return render_template("register.html")

        try:

            send_otp_email(
                data["email"],
                data["otp"]
            )

            saved = save_student_registration(data)

            if not saved:
                flash(
                    "Unable to start verification. Please try again."
                )
                return render_template("register.html")

            flash(
                "A verification code has been sent to your email."
            )

            return redirect(
                url_for(
                    "verify_email",
                    email=data["email"]
                )
            )

        except Exception:

            app.logger.exception(
                "Registration email delivery failed"
            )

            flash(
                "Unable to send the verification email. "
                "Please check your email address and try again."
            )

    return render_template("register.html")


# ==========================================
# EMAIL VERIFICATION
# ==========================================

@app.route("/verify-email", methods=["GET", "POST"])
def verify_email():

    email = (
        request.values.get("email", "")
        .strip()
        .lower()
    )

    if not validate_email(email):
        flash(
            "Please register again to start email verification."
        )
        return redirect(url_for("register"))

    if request.method == "POST":

        otp = request.form.get(
            "otp", ""
        ).strip()

        success, message = verify_student_email(
            email,
            otp
        )

        if success:

            flash(message)

            return redirect(url_for("login"))

        flash(message)

    return render_template(
        "verify_email.html",
        email=email
    )


# ==========================================
# RESEND REGISTRATION VERIFICATION OTP
# ==========================================

@app.route("/resend-otp", methods=["POST"])
def resend_otp():

    email = (
        request.form.get("email", "")
        .strip()
        .lower()
    )

    success, message, data = prepare_resend_otp(email)

    if not success:

        flash(message)

        return redirect(
            url_for(
                "verify_email",
                email=email
            )
        )

    try:

        send_otp_email(
            data["email"],
            data["otp"]
        )

        saved = save_student_registration(data)

        if not saved:

            flash(
                "Unable to update your verification code. "
                "Please try again."
            )

        else:

            flash(
                "A new verification code has been sent."
            )

    except Exception:

        app.logger.exception(
            "OTP resend email delivery failed"
        )

        flash(
            "Unable to send a new verification email. "
            "Please try again later."
        )

    return redirect(
        url_for(
            "verify_email",
            email=email
        )
    )


# ==========================================
# FORGOT PASSWORD
# ==========================================

@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():

    if request.method == "POST":

        email = (
            request.form.get("email", "")
            .strip()
            .lower()
        )

        # Clear only the previous password-reset flow.
        clear_password_reset_session()

        success, message, data = prepare_password_reset(
            email
        )

        if not success:

            flash(message)
            return render_template("forgot_password.html")

        if data:

            try:

                send_password_reset_email(
                    data["email"],
                    data["otp"]
                )

            except Exception:

                app.logger.exception(
                    "Password reset email delivery failed"
                )

                # Keep the response generic.
                flash(
                    "If an active, verified account exists for that email, "
                    "a verification code will be sent."
                )

                return render_template("forgot_password.html")

        # Store the email even when no account exists.
        # This prevents the page response from revealing account existence.
        session["password_reset_email"] = email

        flash(message)

        return redirect(
            url_for("verify_reset_otp")
        )

    return render_template("forgot_password.html")


# ==========================================
# VERIFY PASSWORD RESET OTP
# ==========================================

@app.route("/verify-reset-otp", methods=["GET", "POST"])
def verify_reset_otp():

    email = session.get("password_reset_email")

    if not email:
        flash("Please start the password reset process again.")
        return redirect(url_for("forgot_password"))

    if request.method == "POST":

        otp = request.form.get(
            "otp", ""
        ).strip()

        success, message = verify_password_reset_otp(
            email,
            otp
        )

        if success:

            session["password_reset_verified_at"] = (
                datetime.now(timezone.utc).isoformat()
            )

            return redirect(
                url_for("reset_password")
            )

        flash(message)

    return render_template(
        "verify_reset_otp.html",
        email=email
    )


# ==========================================
# RESEND PASSWORD RESET OTP
# ==========================================

@app.route("/resend-reset-otp", methods=["POST"])
def resend_reset_otp():

    email = session.get("password_reset_email")

    if not email:
        flash("Please start the password reset process again.")
        return redirect(url_for("forgot_password"))

    # A new OTP invalidates any earlier verified state.
    session.pop("password_reset_verified_at", None)

    success, message, data = prepare_password_reset_resend(
        email
    )

    if not success:

        flash(
            "If an active, verified account exists for that email, "
            "a verification code will be sent."
        )

        return redirect(url_for("verify_reset_otp"))

    if data:

        try:

            send_password_reset_email(
                data["email"],
                data["otp"]
            )

        except Exception:

            app.logger.exception(
                "Password reset OTP resend failed"
            )

    flash(
        "If an active, verified account exists for that email, "
        "a verification code will be sent."
    )

    return redirect(
        url_for("verify_reset_otp")
    )


# ==========================================
# RESET PASSWORD
# ==========================================

@app.route("/reset-password", methods=["GET", "POST"])
def reset_password():

    if not password_reset_session_is_verified():

        flash(
            "Please verify your email before resetting your password."
        )

        return redirect(
            url_for("forgot_password")
        )

    email = session.get("password_reset_email")

    if request.method == "POST":

        new_password = request.form.get(
            "password", ""
        )

        confirm_password = request.form.get(
            "confirm_password", ""
        )

        if new_password != confirm_password:

            flash("Passwords do not match.")

            return render_template("reset_password.html")

        success, message = reset_user_password(
            email,
            new_password
        )

        if success:

            clear_password_reset_session()

            flash(
                "Your password has been reset successfully. "
                "Please login using your new password."
            )

            return redirect(
                url_for("login")
            )

        flash(message)

    return render_template("reset_password.html")


# ==========================================
# USER LOGIN
# ==========================================

@app.route("/login", methods=["GET", "POST"])
def login():

    if "user_id" in session:

        user = get_current_user()

        if user:

            if user["role"] == "admin":
                return redirect(url_for("admin_dashboard"))

            return redirect(url_for("dashboard"))

    if request.method == "POST":

        email = request.form.get(
            "email", ""
        ).strip()

        password = request.form.get(
            "password", ""
        )

        user = authenticate_user(
            email,
            password
        )

        if user:

            session.clear()

            session["user_id"] = user["id"]
            session["email"] = user["email"]
            session["role"] = user["role"]

            session.permanent = True

            flash("Login successful.")

            if user["role"] == "admin":
                return redirect(url_for("admin_dashboard"))

            return redirect(url_for("dashboard"))

        flash(
            "Invalid email or password. "
            "Account may be deactivated."
        )

    return render_template("login.html")


# ==========================================
# USER LOGOUT
# ==========================================

@app.route("/logout", methods=["POST"])
@login_required
def logout():

    session.clear()

    flash("You have been logged out.")

    return redirect(url_for("login"))


# ==========================================
# STUDENT DASHBOARD
# ==========================================

@app.route("/dashboard")
@login_required
def dashboard():

    user = get_current_user()

    if user["role"] == "admin":
        return redirect(url_for("admin_dashboard"))

    user_id = user["id"]

    stats = get_dashboard_stats(
        user_id=user_id,
        is_admin=False
    )

    recent_scans = get_history(
        user_id=user_id
    )[:5]

    return render_template(
        "dashboard.html",
        stats=stats,
        recent_scans=recent_scans
    )


# ==========================================
# ADMIN DASHBOARD
# ==========================================

@app.route("/admin")
@admin_required
def admin_dashboard():

    stats = get_dashboard_stats(
        is_admin=True
    )

    recent_scans = get_history(
        is_admin=True
    )[:5]

    student_count = get_student_count()

    return render_template(
        "admin_dashboard.html",
        stats=stats,
        recent_scans=recent_scans,
        student_count=student_count
    )


# ==========================================
# ADMIN MANAGEMENT
# ==========================================

@app.route("/admin/manage", methods=["GET", "POST"])
@admin_required
def admin_management():

    if request.method == "POST":

        email = request.form.get(
            "email", ""
        ).strip().lower()

        password = request.form.get(
            "password", ""
        )

        confirm_password = request.form.get(
            "confirm_password", ""
        )

        if not validate_email(email):
            flash("Please enter a valid email address.")
            return redirect(url_for("admin_management"))

        password_valid, password_message = validate_password(
            password
        )

        if not password_valid:
            flash(password_message)
            return redirect(url_for("admin_management"))

        if password != confirm_password:
            flash("Passwords do not match.")
            return redirect(url_for("admin_management"))

        try:

            password_hash = generate_password_hash(
                password
            )

            created = create_user(
                email=email,
                password_hash=password_hash,
                role="admin"
            )

            if created:
                flash(
                    "New admin account created successfully."
                )
            else:
                flash(
                    "An account with this email already exists."
                )

        except Exception:

            app.logger.exception(
                "Admin account creation failed"
            )

            flash(
                "Unable to create admin account. Please try again."
            )

        return redirect(url_for("admin_management"))

    admins = get_all_admins()

    return render_template(
        "admin_management.html",
        admins=admins
    )


# ==========================================
# ACTIVATE / DEACTIVATE ADMIN
# ==========================================

@app.route(
    "/admin/manage/<int:admin_id>/status",
    methods=["POST"]
)
@admin_required
def update_admin_status(admin_id):

    current_user_id = session["user_id"]

    if admin_id == current_user_id:
        flash(
            "You cannot deactivate your own admin account."
        )
        return redirect(url_for("admin_management"))

    action = request.form.get(
        "action", ""
    )

    if action == "deactivate":
        new_status = False

    elif action == "activate":
        new_status = True

    else:
        flash("Invalid admin status action.")
        return redirect(url_for("admin_management"))

    try:

        success, message = set_admin_status(
            admin_id,
            new_status
        )

        flash(message)

    except Exception:

        app.logger.exception(
            "Admin status update failed"
        )

        flash("Unable to update admin status.")

    return redirect(url_for("admin_management"))


# ==========================================
# USER MANAGEMENT - VIEW STUDENTS
# ==========================================

@app.route("/admin/users")
@admin_required
def user_management():

    students = get_all_students()

    student_count = get_student_count()

    active_students = sum(
        1 for student in students
        if student["is_active"]
    )

    inactive_students = (
        student_count - active_students
    )

    return render_template(
        "user_management.html",
        students=students,
        student_count=student_count,
        active_students=active_students,
        inactive_students=inactive_students
    )


# ==========================================
# ACTIVATE / DEACTIVATE STUDENT
# ==========================================

@app.route(
    "/admin/users/<int:student_id>/status",
    methods=["POST"]
)
@admin_required
def update_student_status(student_id):

    action = request.form.get(
        "action", ""
    )

    if action == "deactivate":
        new_status = False

    elif action == "activate":
        new_status = True

    else:
        flash("Invalid student status action.")
        return redirect(url_for("user_management"))

    try:

        student = get_student_by_id(student_id)

        if not student:
            flash("Student account not found.")
            return redirect(url_for("user_management"))

        success, message = set_student_status(
            student_id,
            new_status
        )

        flash(message)

    except Exception:

        app.logger.exception(
            "Student status update failed"
        )

        flash("Unable to update student account.")

    return redirect(url_for("user_management"))


# ==========================================
# INTERNSHIP ANALYSIS
# ==========================================

@app.route("/analyze", methods=["GET", "POST"])
@login_required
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
                error=(
                    "Job description must be under 5000 characters."
                )
            ), 400

        if email:

            email_pattern = (
                r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$"
            )

            if not re.fullmatch(email_pattern, email):

                return render_template(
                    "analyze.html",
                    error=(
                        "Please enter a valid recruiter email address."
                    )
                ), 400

        if website:

            website_to_check = website

            if "://" not in website_to_check:
                website_to_check = (
                    "https://" + website_to_check
                )

            try:

                parsed_url = urlparse(
                    website_to_check
                )

                hostname = parsed_url.hostname

                if (
                    parsed_url.scheme not in ("http", "https")
                    or not hostname
                    or "." not in hostname
                    or hostname.startswith(".")
                    or hostname.endswith(".")
                    or any(
                        char.isspace()
                        for char in website
                    )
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
                        error=(
                            "Please enter a valid company website."
                        )
                    ), 400

            except ValueError:

                return render_template(
                    "analyze.html",
                    error=(
                        "Please enter a valid company website."
                    )
                ), 400

        result = analyze_risk(
            company,
            role,
            website,
            email,
            description
        )

        final_score = result["score"]
        final_level = result["level"]
        final_reasons = list(
            result["reasons"]
        )

        offer_warnings = []
        offer_text = ""
        offer_mismatches = []

        uploaded_file = request.files.get(
            "offer_letter"
        )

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
                        "Invalid PDF file. "
                        "Please upload a genuine PDF."
                    ]

                else:

                    offer_result = analyze_offer_letter(
                        uploaded_file,
                        company_name=company,
                        role=role,
                        description=description
                    )

                    if offer_result["success"]:

                        offer_warnings = (
                            offer_result["warnings"]
                        )

                        offer_text = offer_result["text"]

                        offer_mismatches = (
                            offer_result.get(
                                "mismatches", []
                            )
                        )

                        if offer_mismatches:

                            adjusted_result = (
                                adjust_risk_for_offer_mismatches(
                                    final_score,
                                    offer_mismatches
                                )
                            )

                            final_score = (
                                adjusted_result["score"]
                            )

                            final_level = (
                                adjusted_result["level"]
                            )

                            final_reasons.extend(
                                adjusted_result["reasons"]
                            )

                    else:

                        offer_warnings = (
                            offer_result["warnings"]
                        )

        save_scan(
            company,
            role,
            website,
            email,
            description,
            final_score,
            final_level,
            user_id=session["user_id"]
        )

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

    app.logger.warning(
        "Request rejected with HTTP 413. Content-Length: %s bytes",
        request.content_length
    )

    return render_template(
        "analyze.html",
        error=(
            "The submitted request exceeded a server upload limit. "
            "Please try again with a smaller file. "
            "If this continues with a small PDF, contact the administrator."
        )
    ), 413


# ==========================================
# SERVER ERROR HANDLER
# ==========================================

@app.errorhandler(500)
def internal_server_error(error):

    app.logger.exception(
        "Unexpected server error"
    )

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
@login_required
def history():

    user = get_current_user()

    if user["role"] == "admin":
        records = get_history(
            is_admin=True
        )
    else:
        records = get_history(
            user_id=user["id"]
        )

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
