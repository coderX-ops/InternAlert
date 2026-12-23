
import re
import secrets
import hashlib
import hmac

from datetime import datetime, timedelta, timezone

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

from database import (
    create_user,
    get_user_by_email,
    save_pending_verification,
    get_pending_verification,
    increment_verification_attempts,
    delete_pending_verification,

    save_password_reset,
    get_password_reset,
    increment_password_reset_attempts,
    delete_password_reset,
    update_user_password
)


# ==========================================
# OTP SETTINGS
# ==========================================

OTP_EXPIRY_MINUTES = 10
OTP_MAX_ATTEMPTS = 5
OTP_RESEND_COOLDOWN_SECONDS = 60

PASSWORD_RESET_SESSION_MINUTES = 10


# ==========================================
# EMAIL VALIDATION
# ==========================================

def validate_email(email):

    email = (email or "").strip().lower()

    pattern = r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$"

    return (
        len(email) <= 254
        and re.fullmatch(pattern, email) is not None
    )


# ==========================================
# PASSWORD VALIDATION
# ==========================================

def validate_password(password):

    if not isinstance(password, str):
        return False, "Please enter a valid password."

    if len(password) < 8:
        return False, "Password must contain at least 8 characters."

    if len(password) > 128:
        return False, "Password cannot exceed 128 characters."

    if not re.search(r"[A-Za-z]", password):
        return False, "Password must contain at least one letter."

    if not re.search(r"[0-9]", password):
        return False, "Password must contain at least one number."

    return True, "Password is valid."


# ==========================================
# OTP GENERATION
# ==========================================

def generate_otp():

    return f"{secrets.randbelow(1000000):06d}"


# ==========================================
# OTP HASHING
# ==========================================

def hash_otp(otp):

    return hashlib.sha256(
        otp.encode("utf-8")
    ).hexdigest()


# ==========================================
# DATETIME HELPERS
# ==========================================

def current_utc_time():

    return datetime.now(timezone.utc)


def parse_datetime(value):

    if isinstance(value, datetime):

        parsed = value

    else:

        parsed = datetime.fromisoformat(str(value))

    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)

    return parsed.astimezone(timezone.utc)


# ==========================================
# PREPARE STUDENT REGISTRATION
# ==========================================

def prepare_student_registration(email, password):

    email = (email or "").strip().lower()

    if not validate_email(email):

        return False, "Please enter a valid email address.", None

    password_valid, password_message = validate_password(password)

    if not password_valid:

        return False, password_message, None

    try:

        existing_user = get_user_by_email(email)

        if existing_user:

            return (
                False,
                "An account with this email already exists.",
                None
            )

        password_hash = generate_password_hash(password)

        otp = generate_otp()

        now = current_utc_time()

        expires_at = (
            now + timedelta(minutes=OTP_EXPIRY_MINUTES)
        ).isoformat()

        data = {
            "email": email,
            "password_hash": password_hash,
            "otp": otp,
            "otp_hash": hash_otp(otp),
            "expires_at": expires_at,
            "last_sent_at": now.isoformat()
        }

        return True, "Registration details validated.", data

    except Exception:

        return (
            False,
            "Unable to start registration. Please try again.",
            None
        )


# ==========================================
# SAVE PENDING STUDENT REGISTRATION
# ==========================================

def save_student_registration(data):

    try:

        return save_pending_verification(
            email=data["email"],
            password_hash=data["password_hash"],
            otp_hash=data["otp_hash"],
            expires_at=data["expires_at"],
            last_sent_at=data["last_sent_at"]
        )

    except Exception:

        return False


# ==========================================
# PREPARE RESEND OTP
# ==========================================

def prepare_resend_otp(email):

    email = (email or "").strip().lower()

    if not validate_email(email):

        return False, "Invalid email address.", None

    try:

        pending = get_pending_verification(email)

        if not pending:

            return (
                False,
                "No pending registration found. Please register again.",
                None
            )

        now = current_utc_time()

        last_sent = parse_datetime(
            pending["last_sent_at"]
        )

        elapsed = (now - last_sent).total_seconds()

        if elapsed < OTP_RESEND_COOLDOWN_SECONDS:

            remaining = int(
                OTP_RESEND_COOLDOWN_SECONDS - elapsed
            ) + 1

            return (
                False,
                f"Please wait {remaining} seconds before requesting another OTP.",
                None
            )

        otp = generate_otp()

        data = {
            "email": email,
            "password_hash": pending["password_hash"],
            "otp": otp,
            "otp_hash": hash_otp(otp),
            "expires_at": (
                now + timedelta(minutes=OTP_EXPIRY_MINUTES)
            ).isoformat(),
            "last_sent_at": now.isoformat()
        }

        return True, "New OTP prepared.", data

    except Exception:

        return (
            False,
            "Unable to resend OTP. Please try again.",
            None
        )


# ==========================================
# VERIFY STUDENT EMAIL
# ==========================================

def verify_student_email(email, otp):

    email = (email or "").strip().lower()
    otp = (otp or "").strip()

    if not validate_email(email):

        return False, "Invalid email address."

    if not re.fullmatch(r"[0-9]{6}", otp):

        return False, "Please enter a valid 6-digit OTP."

    try:

        pending = get_pending_verification(email)

        if not pending:

            return (
                False,
                "No pending registration found. Please register again."
            )

        if pending["attempts"] >= OTP_MAX_ATTEMPTS:

            delete_pending_verification(email)

            return (
                False,
                "Too many incorrect attempts. Please register again."
            )

        expires_at = parse_datetime(
            pending["expires_at"]
        )

        if current_utc_time() > expires_at:

            delete_pending_verification(email)

            return (
                False,
                "Your OTP has expired. Please register again."
            )

        stored_hash = pending["otp_hash"]
        entered_hash = hash_otp(otp)

        if not hmac.compare_digest(
            stored_hash,
            entered_hash
        ):

            increment_verification_attempts(email)

            return (
                False,
                "Incorrect OTP. Please check your email and try again."
            )

        created = create_user(
            email=email,
            password_hash=pending["password_hash"],
            role="student",
            is_verified=True
        )

        if not created:

            delete_pending_verification(email)

            return (
                False,
                "An account with this email already exists."
            )

        delete_pending_verification(email)

        return True, "Email verified. Your account has been created successfully."

    except Exception:

        return (
            False,
            "Verification failed. Please try again."
        )


# ==========================================
# PREPARE PASSWORD RESET
# ==========================================

def prepare_password_reset(email):

    email = (email or "").strip().lower()

    if not validate_email(email):

        return False, "If an active, verified account exists for that email, a verification code will be sent.", None

    try:

        user = get_user_by_email(email)

        # Do not disclose whether an account exists.

        if (
            not user
            or not user["is_active"]
            or not user["is_verified"]
        ):

            return (
                True,
                "If an active, verified account exists for that email, a verification code will be sent.",
                None
            )

        now = current_utc_time()

        existing_reset = get_password_reset(email)

        if existing_reset:

            last_sent = parse_datetime(
                existing_reset["last_sent_at"]
            )

            elapsed = (now - last_sent).total_seconds()

            if elapsed < OTP_RESEND_COOLDOWN_SECONDS:

                return (
                    True,
                    "If an active, verified account exists for that email, a verification code will be sent.",
                    None
                )

        otp = generate_otp()

        otp_hash = hash_otp(otp)

        expires_at = (
            now + timedelta(minutes=OTP_EXPIRY_MINUTES)
        ).isoformat()

        last_sent_at = now.isoformat()

        save_password_reset(
            email=email,
            otp_hash=otp_hash,
            expires_at=expires_at,
            last_sent_at=last_sent_at
        )

        data = {
            "email": email,
            "otp": otp
        }

        return (
            True,
            "If an active, verified account exists for that email, a verification code will be sent.",
            data
        )

    except Exception:

        return (
            False,
            "Unable to process your request. Please try again.",
            None
        )


# ==========================================
# PREPARE PASSWORD RESET OTP RESEND
# ==========================================

def prepare_password_reset_resend(email):

    email = (email or "").strip().lower()

    generic_message = (
        "If an active, verified account exists for that email, "
        "a verification code will be sent."
    )

    if not validate_email(email):

        return True, generic_message, None

    try:

        user = get_user_by_email(email)

        if (
            not user
            or not user["is_active"]
            or not user["is_verified"]
        ):

            return True, generic_message, None

        pending = get_password_reset(email)

        if not pending:

            return True, generic_message, None

        now = current_utc_time()

        last_sent = parse_datetime(
            pending["last_sent_at"]
        )

        elapsed = (now - last_sent).total_seconds()

        if elapsed < OTP_RESEND_COOLDOWN_SECONDS:

            return True, generic_message, None

        otp = generate_otp()

        save_password_reset(
            email=email,
            otp_hash=hash_otp(otp),
            expires_at=(
                now + timedelta(minutes=OTP_EXPIRY_MINUTES)
            ).isoformat(),
            last_sent_at=now.isoformat()
        )

        return (
            True,
            generic_message,
            {
                "email": email,
                "otp": otp
            }
        )

    except Exception:

        return False, "Unable to process your request.", None


# ==========================================
# VERIFY PASSWORD RESET OTP
# ==========================================

def verify_password_reset_otp(email, otp):

    email = (email or "").strip().lower()
    otp = (otp or "").strip()

    if not validate_email(email):

        return False, "Invalid email address."

    if not re.fullmatch(r"[0-9]{6}", otp):

        return False, "Please enter a valid 6-digit OTP."

    try:

        user = get_user_by_email(email)

        if (
            not user
            or not user["is_active"]
            or not user["is_verified"]
        ):

            return False, "Invalid or expired verification code."

        pending = get_password_reset(email)

        if not pending:

            return False, "Invalid or expired verification code."

        if pending["attempts"] >= OTP_MAX_ATTEMPTS:

            delete_password_reset(email)

            return False, "Too many incorrect attempts. Please request a new code."

        expires_at = parse_datetime(
            pending["expires_at"]
        )

        if current_utc_time() > expires_at:

            delete_password_reset(email)

            return False, "Your verification code has expired. Please request a new one."

        entered_hash = hash_otp(otp)

        if not hmac.compare_digest(
            pending["otp_hash"],
            entered_hash
        ):

            increment_password_reset_attempts(email)

            return False, "Incorrect verification code. Please try again."

        return True, "Email verified successfully."

    except Exception:

        return False, "Unable to verify the code. Please try again."


# ==========================================
# RESET USER PASSWORD
# ==========================================

def reset_user_password(email, new_password):

    email = (email or "").strip().lower()

    if not validate_email(email):

        return False, "Invalid email address."

    password_valid, password_message = validate_password(
        new_password
    )

    if not password_valid:

        return False, password_message

    try:

        user = get_user_by_email(email)

        if (
            not user
            or not user["is_active"]
            or not user["is_verified"]
        ):

            return False, "Unable to reset the password. Please try again."

        pending = get_password_reset(email)

        if not pending:

            return False, "Password reset session has expired. Please start again."

        if current_utc_time() > parse_datetime(
            pending["expires_at"]
        ):

            delete_password_reset(email)

            return False, "Password reset session has expired. Please start again."

        password_hash = generate_password_hash(
            new_password
        )

        updated = update_user_password(
            email,
            password_hash
        )

        if not updated:

            return False, "Unable to update your password. Please try again."

        delete_password_reset(email)

        return True, "Your password has been reset successfully."

    except Exception:

        return False, "Unable to reset your password. Please try again."


# ==========================================
# USER LOGIN
# ==========================================

def authenticate_user(email, password):

    email = (email or "").strip().lower()

    if not validate_email(email):
        return None

    if not isinstance(password, str) or not password:
        return None

    if len(password) > 128:
        return None

    try:

        user = get_user_by_email(email)

        if not user:
            return None

        # BLOCK DEACTIVATED ACCOUNTS

        if not user["is_active"]:
            return None

        if not check_password_hash(
            user["password_hash"],
            password
        ):
            return None

        return {
            "id": user["id"],
            "email": user["email"],
            "role": user["role"]
        }

    except Exception:

        return None
