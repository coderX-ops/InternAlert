
from getpass import getpass

from werkzeug.security import generate_password_hash

from database import init_db, create_user
from auth import validate_email, validate_password


def main():

    print("\n================================")
    print(" INTERN ALERT - ADMIN SETUP")
    print("================================\n")

    init_db()

    email = input("Enter admin email: ").strip().lower()

    if not validate_email(email):
        print("Invalid email address.")
        return

    password = getpass("Create admin password: ")

    valid, message = validate_password(password)

    if not valid:
        print(message)
        return

    confirm_password = getpass("Confirm admin password: ")

    if password != confirm_password:
        print("Passwords do not match.")
        return

    password_hash = generate_password_hash(password)

    try:
        created = create_user(
            email=email,
            password_hash=password_hash,
            role="admin"
        )

        if created:
            print("\nAdmin account created successfully!")
            print("You can now log in using this account.")

        else:
            print("\nAn account with this email already exists.")

    except Exception as error:
        print("Admin creation failed:", type(error).__name__)


if __name__ == "__main__":
    main()
