
import re

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

from database import create_user, get_user_by_email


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
# STUDENT REGISTRATION
# ==========================================

def register_student(email, password):

    email = (email or "").strip().lower()

    if not validate_email(email):
        return False, "Please enter a valid email address."

    password_valid, password_message = validate_password(password)

    if not password_valid:
        return False, password_message

    try:

        password_hash = generate_password_hash(password)

        created = create_user(
            email=email,
            password_hash=password_hash,
            role="student"
        )

        if not created:
            return False, "An account with this email already exists."

        return True, "Registration successful."

    except Exception as error:

        print("REGISTRATION ERROR:", type(error).__name__, str(error))

        return False, "Registration failed. Please try again."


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

    except Exception as error:

        print("LOGIN ERROR:", type(error).__name__, str(error))

        return None
