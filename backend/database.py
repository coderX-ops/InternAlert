
import sqlite3
import os
from contextlib import contextmanager

# ==========================================
# DATABASE CONFIGURATION
# ==========================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "internalert.db")


# ==========================================
# DATABASE CONNECTION
# ==========================================

@contextmanager
def get_connection():

    conn = sqlite3.connect(
        DB_PATH,
        timeout=10
    )

    conn.row_factory = sqlite3.Row

    try:
        yield conn
        conn.commit()

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()


# ==========================================
# CREATE DATABASE AND TABLE
# ==========================================

def init_db():

    try:
        with get_connection() as conn:

            conn.execute("""
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    company TEXT,
                    role TEXT,
                    website TEXT,
                    email TEXT,
                    description TEXT,
                    score INTEGER,
                    level TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)

        print("InternAlert database initialized successfully.")

    except sqlite3.Error as error:
        print("Database initialization error:", error)
        raise


# ==========================================
# SAVE INTERNSHIP SCAN
# ==========================================

def save_scan(
    company,
    role,
    website,
    email,
    description,
    score,
    level
):
    
    # DATABASE INPUT VALIDATION

    required_fields = {
        "Company": company,
        "Role": role,
        "Description": description
    }

    for field_name, value in required_fields.items():
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{field_name} cannot be empty.")

    if not isinstance(score, int) or not 1 <= score <= 100:
        raise ValueError("Risk score must be between 1 and 100.")

    allowed_levels = [
        "Low Risk",
        "Medium Risk",
        "High Risk"
    ]

    if level not in allowed_levels:
        raise ValueError("Invalid risk level.")

    if len(company) > 120 or len(role) > 120:
        raise ValueError("Company name or role is too long.")

    if len(description) > 5000:
        raise ValueError("Job description is too long.")


    try:
        with get_connection() as conn:

            conn.execute("""
                INSERT INTO scans
                (
                    company,
                    role,
                    website,
                    email,
                    description,
                    score,
                    level
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                company,
                role,
                website,
                email,
                description,
                score,
                level
            ))

        return True

    except sqlite3.Error as error:
        print("Error saving internship scan:", error)
        raise


# ==========================================
# GET PREVIOUS SCANS
# ==========================================

def get_history():

    try:
        with get_connection() as conn:

            cursor = conn.execute("""
                SELECT *
                FROM scans
                ORDER BY id DESC
            """)

            records = cursor.fetchall()

            history = []

            for record in records:

                if record["level"] == "High Risk":
                    level_class = "high"

                elif record["level"] == "Medium Risk":
                    level_class = "medium"

                else:
                    level_class = "low"

                history.append({
                    "company": record["company"],
                    "role": record["role"],
                    "score": record["score"],
                    "level": record["level"],
                    "level_class": level_class
                })

            return history

    except sqlite3.Error as error:
        print("Error retrieving scan history:", error)
        raise


# ==========================================
# GET DASHBOARD STATISTICS
# ==========================================

def get_dashboard_stats():

    try:
        with get_connection() as conn:

            # Total scans
            cursor = conn.execute(
                "SELECT COUNT(*) FROM scans"
            )
            total_scans = cursor.fetchone()[0]

            # High-risk scans
            cursor = conn.execute(
                "SELECT COUNT(*) FROM scans WHERE level = ?",
                ("High Risk",)
            )
            high_risk = cursor.fetchone()[0]

            # Low-risk scans
            cursor = conn.execute(
                "SELECT COUNT(*) FROM scans WHERE level = ?",
                ("Low Risk",)
            )
            low_risk = cursor.fetchone()[0]

            return {
                "total_scans": total_scans,
                "high_risk": high_risk,
                "low_risk": low_risk
            }

    except sqlite3.Error as error:
        print("Error retrieving dashboard statistics:", error)
        raise
