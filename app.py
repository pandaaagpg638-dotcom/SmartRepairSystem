from multiprocessing.dummy import connection
from sre_constants import SUCCESS
from unittest import result

from flask import Flask, render_template, request, redirect, url_for, flash, session, jsonify, g
import mysql.connector
from werkzeug.security import generate_password_hash, check_password_hash
import webbrowser
from threading import Timer
import random
from datetime import datetime, timedelta
import os
from dotenv import load_dotenv
import smtplib
from email.message import EmailMessage
from flask import request



load_dotenv()


# =========================================================
# FLASK APP
# =========================================================

app = Flask(__name__)

# =========================================================
# EMAIL CONFIGURATION
# =========================================================

MAIL_HOST = "smtp.gmail.com"
MAIL_PORT = 587


MAIL_USERNAME = os.getenv(
    "SMART_REPAIR_EMAIL",
    ""
).strip()

MAIL_PASSWORD = os.getenv(
    "SMART_REPAIR_EMAIL_PASSWORD",
    ""
).strip().replace(" ", "")

print("EMAIL CONFIGURED:", bool(MAIL_USERNAME))
print("APP PASSWORD CONFIGURED:", bool(MAIL_PASSWORD))

app.secret_key = "smart-repair-system-secret-key"

# =========================================================
# SEND PASSWORD RESET OTP EMAIL
# =========================================================

def send_password_reset_email(
    to_email,
    full_name,
    otp,
    role,
    expires_at
):

    if not MAIL_USERNAME or not MAIL_PASSWORD:

        raise RuntimeError(
            "Email configuration is missing. "
            "Set SMART_REPAIR_EMAIL and "
            "SMART_REPAIR_EMAIL_PASSWORD."
        )

    message = EmailMessage()

    message["Subject"] = (
        "Smart Repair System - Password Reset OTP"
    )

    message["From"] = MAIL_USERNAME

    message["To"] = to_email

    message.set_content(
        f"""
Hello {full_name},

You requested to reset your password for your
Smart Repair System {role} account.

Your OTP is:

{otp}

This OTP is valid for 10 minutes.

Please do not share this OTP with anyone.

If you did not request a password reset,
you can safely ignore this email.

Regards,
Smart Repair System
"""
    )

    with smtplib.SMTP(
        MAIL_HOST,
        MAIL_PORT
    ) as smtp:

        smtp.starttls()

        smtp.login(
            MAIL_USERNAME,
            MAIL_PASSWORD
        )

        smtp.send_message(
            message
        )

def send_registration_otp_email(

    to_email,
    full_name,
    otp,
    role,
    expires_at
    ):

    import smtplib
    import ssl
    from email.message import EmailMessage

    sender_email = MAIL_USERNAME
    sender_password = MAIL_PASSWORD

    if not sender_email or not sender_password:
        raise RuntimeError(
            "Gmail email or App Password is not configured."
        )

    message = EmailMessage()
    message["Subject"] = "Smart Repair System - Account Verification OTP"
    message["From"] = sender_email
    message["To"] = to_email

    message.set_content(
        f"""Hello {full_name},

Welcome to Smart Repair System.

Your {role} account registration OTP is:
{otp}

This OTP is valid until:
{expires_at.strftime("%d-%m-%Y %I:%M %p")}

Please do not share this OTP with anyone.

Regards,
Smart Repair System
"""
    )

    try:
        print("OTP EMAIL: Connecting to Gmail TLS on port 587...")

        context = ssl.create_default_context()

        with smtplib.SMTP(
            "smtp.gmail.com",
            587,
            timeout=30
        ) as server:

            server.ehlo()
            server.starttls(context=context)
            server.ehlo()

            print("OTP EMAIL: Logging in...")
            print("SMTP username:", sender_email)
            print("SMTP password length:", len(sender_password))
            server.login(sender_email, sender_password)

            print("OTP EMAIL: Login successful. Sending...")
            server.send_message(message)

        print("OTP EMAIL: SENT SUCCESSFULLY")

    except Exception as error:
        print("OTP EMAIL FAILURE TYPE:", type(error).__name__)
        print("OTP EMAIL FAILURE DETAILS:", str(error))
        raise

# =========================================================
# REGISTRATION OTP TABLE
# =========================================================

def ensure_registration_otp_table():

    connection = None
    cursor = None

    try:

        connection = get_db_connection()

        cursor = connection.cursor()

        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS registration_otps
            (
                id INT AUTO_INCREMENT PRIMARY KEY,

                user_id INT NOT NULL,

                otp VARCHAR(10) NOT NULL,

                expires_at DATETIME NOT NULL,

                verified BOOLEAN DEFAULT FALSE,

                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,

                FOREIGN KEY (user_id)
                    REFERENCES users(id)
                    ON DELETE CASCADE
            )
            """
        )

        connection.commit()

        print(
            "Registration OTP table ready."
        )

    except Exception as error:

        if connection:
            connection.rollback()

        print(
            "REGISTRATION OTP TABLE ERROR:",
            error
        )

        raise

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()   

# =========================================================
# REGISTRATION OTP VERIFICATION PAGE
# =========================================================

@app.route(
    "/verify-registration",
    methods=["GET"]
)
def verify_registration():

    user_id = session.get(
        "registration_user_id"
    )

    email = session.get(
        "registration_email"
    )

    role = session.get(
        "registration_role"
    )


    if not user_id or not email or not role:

        flash(
            "Registration verification session expired.",
            "error"
        )

        return redirect(
            url_for("register")
        )


    return render_template(
        "verify_registration.html",
        email=email,
        role=role
    )


# =========================================================
# VERIFY REGISTRATION OTP
# =========================================================

@app.route(
    "/verify-registration-otp",
    methods=["POST"]
)
def verify_registration_otp():

    user_id = session.get(
        "registration_user_id"
    )


    if not user_id:

        return jsonify({
            "success": False,
            "message": "Registration session expired."
        }), 400


    data = request.get_json(
        silent=True
    ) or {}


    otp = str(
        data.get(
            "otp",
            ""
        )
    ).strip()


    if not otp.isdigit() or len(otp) != 6:

        return jsonify({
            "success": False,
            "message": "Please enter a valid 6-digit OTP."
        }), 400


    connection = None
    cursor = None


    try:

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )


        cursor.execute(
            """
            SELECT
                id,
                otp,
                expires_at,
                verified
            FROM registration_otps
            WHERE user_id = %s
            ORDER BY created_at DESC, id DESC
            LIMIT 1
            """,
            (
                user_id,
            )
        )


        record = cursor.fetchone()


        if not record:

            return jsonify({
                "success": False,
                "message": "OTP not found. Please request a new OTP."
            }), 400


        if bool(record["verified"]):

            return jsonify({
                "success": False,
                "message": "This account is already verified."
            }), 400


        if datetime.now() > record["expires_at"]:

            return jsonify({
                "success": False,
                "message": "OTP has expired. Please resend OTP."
            }), 400


        if str(record["otp"]) != otp:

            return jsonify({
                "success": False,
                "message": "Invalid OTP."
            }), 400


        cursor.execute(
            """
            UPDATE registration_otps
            SET verified = TRUE
            WHERE id = %s
            """,
            (
                record["id"],
            )
        )


        connection.commit()


        session.pop(
            "registration_user_id",
            None
        )

        session.pop(
            "registration_email",
            None
        )

        session.pop(
            "registration_role",
            None
        )


        return jsonify({
            "success": True,
            "message": "Account verified successfully."
        })


    except Exception as error:

        if connection:

            connection.rollback()


        print(
            "REGISTRATION OTP VERIFY ERROR:",
            error
        )


        return jsonify({
            "success": False,
            "message": "Verification failed. Please try again."
        }), 500


    finally:

        if cursor:

            cursor.close()

        if connection:

            connection.close()


# =========================================================
# RESEND REGISTRATION OTP
# =========================================================

@app.route(
    "/resend-registration-otp",
    methods=["POST"]
)
def resend_registration_otp():

    user_id = session.get(
        "registration_user_id"
    )

    email = session.get(
        "registration_email"
    )

    role = session.get(
        "registration_role"
    )


    if not user_id or not email or not role:

        return jsonify({
            "success": False,
            "message": "Registration session expired."
        }), 400


    connection = None
    cursor = None


    try:

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )


        # -------------------------------------------------
        # GET USER
        # -------------------------------------------------

        cursor.execute(
            """
            SELECT
                full_name,
                email
            FROM users
            WHERE id = %s
            LIMIT 1
            """,
            (
                user_id,
            )
        )


        user = cursor.fetchone()


        if not user:

            return jsonify({
                "success": False,
                "message": "User account not found."
            }), 404


        otp = str(
            random.randint(
                100000,
                999999
            )
        )


        expires_at = datetime.now() + timedelta(
            minutes=10
        )


        # -------------------------------------------------
        # DELETE OLD OTP
        # -------------------------------------------------

        cursor.execute(
            """
            DELETE FROM registration_otps
            WHERE user_id = %s
            """,
            (
                user_id,
            )
        )


        # -------------------------------------------------
        # INSERT NEW OTP
        # -------------------------------------------------

        cursor.execute(
            """
            INSERT INTO registration_otps
            (
                user_id,
                otp,
                expires_at,
                verified
            )
            VALUES
            (
                %s,
                %s,
                %s,
                FALSE
            )
            """,
            (
                user_id,
                otp,
                expires_at
            )
        )


        # -------------------------------------------------
        # SEND NEW OTP
        # -------------------------------------------------

        send_registration_otp_email(
            user["email"],
            user["full_name"],
            otp,
            role.title(),
            expires_at
        )


        connection.commit()


        return jsonify({
            "success": True,
            "message": "A new OTP has been sent to your email."
        })


    except Exception as error:

        if connection:

            connection.rollback()


        print(
            "RESEND REGISTRATION OTP ERROR:",
            error
        )


        return jsonify({
            "success": False,
            "message": "Unable to resend OTP."
        }), 500


    finally:

        if cursor:

            cursor.close()

        if connection:

            connection.close()
                
# =========================================================
# GLOBAL CUSTOMER APPEARANCE THEME
# =========================================================

@app.context_processor
def inject_customer_theme():

    current_theme = "system"

    try:

        if (
            session.get("user_id")
            and session.get("role", "").strip().lower() == "customer"
        ):

            connection = get_db_connection()

            cursor = connection.cursor(
                dictionary=True
            )

            cursor.execute(
                """
                SELECT theme
                FROM customer_appearance_preferences
                WHERE user_id = %s
                LIMIT 1
                """,
                (
                    session.get("user_id"),
                )
            )

            preference = cursor.fetchone()

            cursor.close()
            connection.close()

            if preference and preference.get("theme"):

                current_theme = (
                    preference["theme"]
                    .strip()
                    .lower()
                )

    except Exception as error:

        print("\n====================================")
        print("GLOBAL THEME ERROR")
        print(error)
        print("====================================")

        current_theme = "system"


    # ---------------------------------------------------------
    # STORE THEME FOR GLOBAL RESPONSE HANDLER
    # ---------------------------------------------------------

    g.customer_theme = current_theme


    return {
        "current_theme": current_theme
    }


# =========================================================
# APPLY CUSTOMER THEME TO ALL CUSTOMER HTML PAGES
# =========================================================

@app.after_request
def apply_customer_theme(response):

    try:

        # -----------------------------------------------------
        # ONLY CUSTOMER
        # -----------------------------------------------------

        if (
            session.get("user_id")
            and session.get("role", "").strip().lower() == "customer"
        ):

            # -------------------------------------------------
            # ONLY HTML RESPONSES
            # -------------------------------------------------

            content_type = response.headers.get(
                "Content-Type",
                ""
            ).lower()

            if "text/html" in content_type:

                theme = getattr(
                    g,
                    "customer_theme",
                    "system"
                )


                # ---------------------------------------------
                # LIGHT MODE
                # ---------------------------------------------

                if theme == "light":

                    theme_class = "light-mode"


                # ---------------------------------------------
                # DARK MODE
                # ---------------------------------------------

                elif theme == "dark":

                    theme_class = "dark-mode"


                # ---------------------------------------------
                # SYSTEM DEFAULT
                # ---------------------------------------------

                else:

                    theme_class = "system-mode"


                # ---------------------------------------------
                # GET HTML
                # ---------------------------------------------

                html = response.get_data(
                    as_text=True
                )


                # ---------------------------------------------
                # ADD THEME CLASS TO BODY
                # ---------------------------------------------

                if "<body" in html.lower():

                    import re

                    body_pattern = re.compile(
                        r"<body(\s[^>]*)?>",
                        re.IGNORECASE
                    )

                    match = body_pattern.search(
                        html
                    )

                    if match:

                        body_tag = match.group(0)


                        # -------------------------------------
                        # BODY ALREADY HAS CLASS
                        # -------------------------------------

                        if re.search(
                            r'\bclass\s*=\s*["\']',
                            body_tag,
                            re.IGNORECASE
                        ):

                            new_body_tag = re.sub(
                                r'class\s*=\s*(["\'])(.*?)\1',
                                lambda m:
                                    'class='
                                    + m.group(1)
                                    + m.group(2)
                                    + ' '
                                    + theme_class
                                    + m.group(1),
                                body_tag,
                                count=1,
                                flags=re.IGNORECASE
                            )


                        # -------------------------------------
                        # BODY HAS NO CLASS
                        # -------------------------------------

                        else:

                            new_body_tag = body_tag.replace(
                                "<body",
                                '<body class="' + theme_class + '"',
                                1
                            )


                        html = (
                            html[:match.start()]
                            + new_body_tag
                            + html[match.end():]
                        )


                        response.set_data(
                            html
                        )


    except Exception as error:

        print("\n====================================")
        print("THEME APPLICATION ERROR")
        print(error)
        print("====================================")


    return response

# =========================================================
# MYSQL DATABASE CONNECTION
# =========================================================

def get_db_connection():
    return mysql.connector.connect(
        host="localhost",
        port=3306,
        user="root",
        password="SmartRepair@2026",
        database="smartrepairdb"
    )

conn = get_db_connection()
cursor = conn.cursor()

cursor.execute("SELECT DATABASE(), @@hostname, @@port")
print("FLASK DATABASE:", cursor.fetchone())

cursor.execute("SELECT COUNT(*) FROM users")
print("FLASK USERS COUNT:", cursor.fetchone())

cursor.close()
conn.close()
# =========================================================
# ID HELPERS
# =========================================================

def get_customer_id_from_user_id(user_id):
    """Return customers.id for a users.id."""
    if not user_id:
        return None
    connection = None
    cursor = None
    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)
        cursor.execute(
            "SELECT id FROM customers WHERE user_id = %s LIMIT 1",
            (user_id,)
        )
        row = cursor.fetchone()
        return row["id"] if row else None
    finally:
        if cursor:
            cursor.close()
        if connection:
            connection.close()


def get_customer_user_id(customer_id):
    """Return users.id for a customers.id."""
    if not customer_id:
        return None
    connection = None
    cursor = None
    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)
        cursor.execute(
            "SELECT user_id FROM customers WHERE id = %s LIMIT 1",
            (customer_id,)
        )
        row = cursor.fetchone()
        return row["user_id"] if row else None
    finally:
        if cursor:
            cursor.close()
        if connection:
            connection.close()


# =========================================================
# HOME
# =========================================================

@app.route("/")
def home():

    return render_template(
        "home.html"
    )


# =========================================================
# LOGIN
# =========================================================

@app.route("/login", methods=["GET", "POST"])
def login():

    # -----------------------------------------------------
    # SHOW LOGIN PAGE
    # -----------------------------------------------------

    if request.method == "GET":

        return render_template(
            "login.html"
        )


    # -----------------------------------------------------
    # GET FORM DATA
    # -----------------------------------------------------

    email = request.form.get(
        "email",
        ""
    ).strip().lower()

    password = request.form.get(
        "password",
        ""
    )

    role = request.form.get(
        "role",
        ""
    ).strip().lower()


    print("\n====================================")
    print("LOGIN ATTEMPT")
    print("EMAIL :", repr(email))
    print("ROLE  :", repr(role))
    print("====================================")


    # -----------------------------------------------------
    # BASIC VALIDATION
    # -----------------------------------------------------

    if not email:

        flash(
            "Please enter your email address.",
            "error"
        )

        return redirect(
            url_for("login")
        )


    if not password:

        flash(
            "Please enter your password.",
            "error"
        )

        return redirect(
            url_for("login")
        )


    if role not in [
        "customer",
        "technician"
    ]:

        flash(
            "Please select Customer or Technician.",
            "error"
        )

        return redirect(
            url_for("login")
        )


    connection = None
    cursor = None


    try:

        connection = get_db_connection()

        check_cursor = connection.cursor()

        check_cursor.execute(
            "SELECT DATABASE(), @@hostname, @@port"
        )
        print("FLASK DB DETAILS:", check_cursor.fetchone())

        check_cursor.execute(
            "SELECT COUNT(*) FROM users"
        )
        print("FLASK USER COUNT:", check_cursor.fetchone())

        check_cursor.close()

        cursor = connection.cursor(
            dictionary=True
        )


        # =================================================
        # STEP 1 - FIND ACCOUNT BY EMAIL
        # =================================================

        cursor.execute(
            """
            SELECT
                id,
                full_name,
                email,
                phone,
                password_hash,
                role
            FROM users
            WHERE LOWER(TRIM(email)) = %s
            LIMIT 1
            """,
            (
                email,
            )
        )


        user = cursor.fetchone()


        print(
            "USER FOUND:",
            user
        )


        # -------------------------------------------------
        # EMAIL NOT FOUND
        # -------------------------------------------------

        if user is None:

            print(
                "LOGIN ERROR: EMAIL NOT FOUND"
            )

            flash(
                "No account found with this email address.",
                "error"
            )

            return redirect(
                url_for("login")
            )


        # =================================================
        # STEP 2 - VERIFY ACCOUNT ROLE
        # =================================================

        database_role = (
            str(
                user.get("role", "")
            )
            .strip()
            .lower()
        )


        print(
            "DATABASE ROLE :",
            repr(database_role)
        )

        print(
            "SELECTED ROLE :",
            repr(role)
        )


        if database_role != role:

            print(
                "LOGIN ERROR: ROLE MISMATCH"
            )


            flash(
                f"This email is registered as a {database_role.title()} account. "
                f"Please select {database_role.title()} to login.",
                "error"
            )


            return redirect(
                url_for("login")
            )


        # =================================================
        # STEP 3 - VERIFY PASSWORD
        # =================================================

        stored_password = user.get(
            "password_hash"
        )


        if not stored_password:

            print(
                "LOGIN ERROR: PASSWORD HASH NOT FOUND"
            )


            flash(
                "This account does not have a valid password. "
                "Please create the account again.",
                "error"
            )


            return redirect(
                url_for("login")
            )


        password_correct = check_password_hash(
            stored_password,
            password
        )


        if not password_correct:

            print(
                "LOGIN ERROR: INCORRECT PASSWORD"
            )


            flash(
                "Incorrect password. Please try again.",
                "error"
            )


            return redirect(
                url_for("login")
            )
                # =================================================
        # STEP 4 - CHECK EMAIL OTP VERIFICATION
        # =================================================

        cursor.execute(
            """
            SELECT verified
            FROM registration_otps
            WHERE user_id = %s
            ORDER BY created_at DESC, id DESC
            LIMIT 1
            """,
            (user["id"],)
        )

        otp_record = cursor.fetchone()

        if not otp_record or not bool(otp_record.get("verified")):

            print("LOGIN BLOCKED: EMAIL OTP NOT VERIFIED")

            flash(
                "Please verify your email with OTP before logging in.",
                "error"
            )

            return redirect(url_for("login"))


        # =================================================
        # STEP 4 - LOGIN SUCCESS
        # =================================================

        session.clear()


        session["user_id"] = user["id"]

        session["full_name"] = user["full_name"]

        session["email"] = user["email"]

        session["role"] = database_role


        print("\n====================================")
        print("LOGIN SUCCESS")
        print("USER ID :", user["id"])
        print("NAME    :", user["full_name"])
        print("EMAIL   :", user["email"])
        print("ROLE    :", database_role)
        print("====================================")


        # =================================================
        # CUSTOMER
        # =================================================

        if database_role == "customer":

            return redirect(
                url_for("customer_dashboard")
            )


        # =================================================
        # TECHNICIAN
        # =================================================

        if database_role == "technician":

            return redirect(
                url_for("technician_dashboard")
            )


        # -------------------------------------------------
        # INVALID ROLE
        # -------------------------------------------------

        session.clear()


        flash(
            "Invalid account role.",
            "error"
        )


        return redirect(
            url_for("login")
        )


    # =====================================================
    # MYSQL ERROR
    # =====================================================

    except mysql.connector.Error as error:

        if connection:

            connection.rollback()


        print("\n====================================")
        print("MYSQL LOGIN ERROR")
        print(error)
        print("====================================")


        flash(
            "Database connection error. Please try again.",
            "error"
        )


        return redirect(
            url_for("login")
        )


    # =====================================================
    # GENERAL ERROR
    # =====================================================

    except Exception as error:

        if connection:

            connection.rollback()


        print("\n====================================")
        print("LOGIN ERROR")
        print(error)
        print("====================================")


        flash(
            "Login failed. Please try again.",
            "error"
        )


        return redirect(
            url_for("login")
        )


    # =====================================================
    # CLOSE DATABASE
    # =====================================================

    finally:

        if cursor:

            cursor.close()

        if connection:

            connection.close()
# =========================================================
# REGISTER PAGE
# =========================================================

@app.route("/register")
def register():

    return render_template(
        "register.html"
    )

# =========================================================
# CUSTOMER REGISTRATION
# =========================================================

@app.route(
    "/register/customer",
    methods=["POST"]
)
def register_customer():

    full_name = request.form.get(
        "full_name",
        ""
    ).strip()

    email = request.form.get(
        "email",
        ""
    ).strip().lower()

    phone = request.form.get(
        "phone",
        ""
    ).strip()

    password = request.form.get(
        "password",
        ""
    )

    confirm_password = request.form.get(
        "confirm_password",
        ""
    )

    city = request.form.get(
        "city",
        ""
    ).strip()

    pincode = request.form.get(
        "pincode",
        ""
    ).strip()

    address = request.form.get(
        "address",
        ""
    ).strip()


    # -----------------------------------------------------
    # VALIDATION
    # -----------------------------------------------------

    if not full_name:

        flash(
            "Please enter your full name.",
            "error"
        )

        return redirect(
            url_for("register")
        )


    if not email:

        flash(
            "Please enter your email address.",
            "error"
        )

        return redirect(
            url_for("register")
        )


    if not phone:

        flash(
            "Please enter your phone number.",
            "error"
        )

        return redirect(
            url_for("register")
        )


    if not password:

        flash(
            "Please create a password.",
            "error"
        )

        return redirect(
            url_for("register")
        )


    if not confirm_password:

        flash(
            "Please confirm your password.",
            "error"
        )

        return redirect(
            url_for("register")
        )


    if password != confirm_password:

        flash(
            "Passwords do not match.",
            "error"
        )

        return redirect(
            url_for("register")
        )


    connection = None
    cursor = None


    try:


        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )


        # -------------------------------------------------
        # CHECK EXISTING CUSTOMER
        # -------------------------------------------------

        cursor.execute(
            """
            SELECT id
            FROM users
            WHERE LOWER(TRIM(email)) = %s
            AND LOWER(TRIM(role)) = 'customer'
            LIMIT 1
            """,
            (
                email,
            )
        )


        existing_user = cursor.fetchone()

        if existing_user:
            user_id = existing_user["id"]

            cursor.execute(
                """
                SELECT verified
                FROM registration_otps
                WHERE user_id = %s
                ORDER BY created_at DESC, id DESC
                LIMIT 1
                """,
                (user_id,)
            )
            otp_record = cursor.fetchone()

            # If already verified, do not register again
            if otp_record and bool(otp_record.get("verified")):
                flash(
                    "Your customer account is already verified. Please login.",
                    "error"
                )
                return redirect(url_for("register"))

    # Account exists but email is not verified: generate a fresh OTP
            otp = str(random.randint(100000, 999999))
            expires_at = datetime.now() + timedelta(minutes=10)
            cursor.execute(
                "DELETE FROM registration_otps WHERE user_id = %s",
                (user_id,)
            )

            cursor.execute(
                """
                INSERT INTO registration_otps
                (user_id, otp, expires_at, verified)
                VALUES (%s, %s, %s, FALSE)
                """,
                (user_id, otp, expires_at)
            )

            send_registration_otp_email(
                email,
                full_name,
                otp,
                "Customer",
                expires_at
            )

            connection.commit()

            session["registration_user_id"] = user_id
            session["registration_email"] = email
            session["registration_role"] = "customer"

            flash(
                "Your email is not verified. A new OTP has been sent to your email.",
                "success"
            )

            return redirect(url_for("verify_registration"))


        # -------------------------------------------------
        # CREATE USER
        # -------------------------------------------------

        password_hash = generate_password_hash(
            password
        )


        cursor.execute(
            """
            INSERT INTO users
            (
                full_name,
                email,
                phone,
                password_hash,
                role
            )
            VALUES
            (
                %s,
                %s,
                %s,
                %s,
                %s
            )
            """,
            (
                full_name,
                email,
                phone,
                password_hash,
                "customer"
            )
        )


        user_id = cursor.lastrowid


        # -------------------------------------------------
        # CREATE CUSTOMER PROFILE
        # -------------------------------------------------

        cursor.execute(
            """
            INSERT INTO customers
            (
                user_id,
                city,
                pincode,
                address
            )
            VALUES
            (
                %s,
                %s,
                %s,
                %s
            )
            """,
            (
                user_id,
                city,
                pincode,
                address
            )
        )


        # -------------------------------------------------
        # GENERATE OTP
        # -------------------------------------------------

        otp = str(
            random.randint(
                100000,
                999999
            )
        )


        expires_at = datetime.now() + timedelta(
            minutes=10
        )


        # -------------------------------------------------
        # REMOVE OLD OTP
        # -------------------------------------------------

        cursor.execute(
            """
            DELETE FROM registration_otps
            WHERE user_id = %s
            """,
            (
                user_id,
            )
        )


        # -------------------------------------------------
        # SAVE NEW OTP
        # -------------------------------------------------

        cursor.execute(
            """
            INSERT INTO registration_otps
            (
                user_id,
                otp,
                expires_at,
                verified
            )
            VALUES
            (
                %s,
                %s,
                %s,
                FALSE
            )
            """,
            (
                user_id,
                otp,
                expires_at
            )
        )


        # -------------------------------------------------
        # SEND OTP EMAIL
        # -------------------------------------------------

        send_registration_otp_email(
            email,
            full_name,
            otp,
            "Customer",
            expires_at
        )


        # -------------------------------------------------
        # COMMIT
        # -------------------------------------------------

        connection.commit()


        # -------------------------------------------------
        # SAVE REGISTRATION SESSION
        # -------------------------------------------------

        session["registration_user_id"] = user_id

        session["registration_email"] = email

        session["registration_role"] = "customer"


        print(
            "Customer registration OTP sent to:",
            email
        )

        print(
            "OTP: [HIDDEN]"
        )


        return redirect(
            url_for(
                "verify_registration"
            )
        )
        
        
    except mysql.connector.Error as error:
        if connection:

                connection.rollback()


        print(
            "CUSTOMER DATABASE ERROR:"
        )

        print(error)


        flash(
            "Customer registration failed. Check terminal.",
            "error"
        )


        return redirect(
            url_for("register")
        )


    except Exception as error:

        if connection:

            connection.rollback()


        print(
            "CUSTOMER REGISTRATION ERROR:"
        )

        print(error)


        flash(
            "Unable to send verification OTP. Please try again.",
            "error"
        )

        print("OTP EMAIL ERROR:", repr(error))


        return redirect(
            url_for("register")
        )


    finally:

        if cursor:

            cursor.close()

        if connection:

            connection.close()

# =========================================================
# TECHNICIAN REGISTRATION
# =========================================================

@app.route(
    "/register/technician",
    methods=["POST"]
)
def register_technician():

    full_name = request.form.get(
        "full_name",
        ""
    ).strip()

    email = request.form.get(
        "email",
        ""
    ).strip().lower()

    phone = request.form.get(
        "phone",
        ""
    ).strip()

    password = request.form.get(
        "password",
        ""
    )

    confirm_password = request.form.get(
        "confirm_password",
        ""
    )

    experience = request.form.get(
        "experience",
        ""
    ).strip()

    selected_skills = request.form.getlist(
        "skills"
    )

    skills = ", ".join(
        selected_skills
    )

    specialization = request.form.get(
        "specialization",
        ""
    ).strip()

    service_area = request.form.get(
        "service_area",
        ""
    ).strip()

    availability = request.form.get(
        "availability",
        ""
    ).strip()

    service_charge = request.form.get(
        "service_charge",
        ""
    ).strip()


    # -----------------------------------------------------
    # VALIDATION
    # -----------------------------------------------------

    if not full_name:

        flash(
            "Please enter your full name.",
            "error"
        )

        return redirect(
            url_for("register")
        )


    if not email:

        flash(
            "Please enter your email address.",
            "error"
        )

        return redirect(
            url_for("register")
        )


    if not phone:

        flash(
            "Please enter your phone number.",
            "error"
        )

        return redirect(
            url_for("register")
        )


    if not password:

        flash(
            "Please create a password.",
            "error"
        )

        return redirect(
            url_for("register")
        )


    if not confirm_password:

        flash(
            "Please confirm your password.",
            "error"
        )

        return redirect(
            url_for("register")
        )


    if password != confirm_password:

        flash(
            "Passwords do not match.",
            "error"
        )

        return redirect(
            url_for("register")
        )


    if not experience:

        flash(
            "Please select your experience.",
            "error"
        )

        return redirect(
            url_for("register")
        )


    if not skills:

        flash(
            "Please select at least one skill.",
            "error"
        )

        return redirect(
            url_for("register")
        )


    if not specialization:

        flash(
            "Please enter your specialization.",
            "error"
        )

        return redirect(
            url_for("register")
        )


    if not service_area:

        flash(
            "Please enter your service area.",
            "error"
        )

        return redirect(
            url_for("register")
        )


    if not availability:

        flash(
            "Please select your availability.",
            "error"
        )

        return redirect(
            url_for("register")
        )


    if not service_charge:

        flash(
            "Please enter your service charge.",
            "error"
        )

        return redirect(
            url_for("register")
        )


    connection = None
    cursor = None


    try:

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True

        )


        # -------------------------------------------------
        # CHECK EXISTING TECHNICIAN
        # -------------------------------------------------

        cursor.execute(
            """
            SELECT id
            FROM users
            WHERE LOWER(TRIM(email)) = %s
            AND LOWER(TRIM(role)) = 'technician'
            LIMIT 1
            """,
            (
                email,
            )
        )


        existing_user = cursor.fetchone()

        if existing_user:
            user_id = existing_user["id"]

            # Check whether technician email is verified
            cursor.execute(
                """
                SELECT verified
                FROM registration_otps
                WHERE user_id = %s
                LIMIT 1
                """,
                (user_id,)
            )

            otp_record = cursor.fetchone()

            # If already verified, do not register again
            if otp_record and bool(otp_record.get("verified")):
                flash(
                    "Your technician account is already verified. Please login.",
                    "error"
                )
                return redirect(url_for("register"))

            # Generate a new OTP for an unverified account
            otp = str(random.randint(100000, 999999))
            expires_at = datetime.now() + timedelta(minutes=10)

            # Delete the previous OTP
            cursor.execute(
                """
                DELETE FROM registration_otps
                WHERE user_id = %s
                """,
                (user_id,)
            )

            # Save the new OTP
            cursor.execute(
                """
                INSERT INTO registration_otps
                (user_id, otp, expires_at, verified)
                VALUES (%s, %s, %s, FALSE)
                """,
                (user_id, otp, expires_at)
            )

            # Send the new OTP to the technician
            send_registration_otp_email(
                email,
                full_name,
                otp,
                "Technician",
                expires_at
            )

            connection.commit()

            # Save registration session
            session["registration_user_id"] = user_id
            session["registration_email"] = email
            session["registration_role"] = "technician"

            flash(
                "Your email is not verified. A new OTP has been sent to your email.",
                "success"
            )

            return redirect(url_for("verify_registration"))


        # -------------------------------------------------
        # CREATE USER
        # -------------------------------------------------

        password_hash = generate_password_hash(
            password
        )


        cursor.execute(
            """
            INSERT INTO users
            (
                full_name,
                email,
                phone,
                password_hash,
                role
            )
            VALUES
            (
                %s,
                %s,
                %s,
                %s,
                %s
            )
            """,
            (
                full_name,
                email,
                phone,
                password_hash,
                "technician"
            )
        )


        user_id = cursor.lastrowid


        # -------------------------------------------------
        # CREATE TECHNICIAN PROFILE
        # -------------------------------------------------

        cursor.execute(
            """
            INSERT INTO technicians
            (
                user_id,
                experience,
                skills,
                specialization,
                service_area,
                availability,
                service_charge
            )
            VALUES
            (
                %s,
                %s,
                %s,
                %s,
                %s,
                %s,
                %s
            )
            """,
            (
                user_id,
                experience,
                skills,
                specialization,
                service_area,
                availability,
                service_charge
            )
        )


        # -------------------------------------------------
        # GENERATE OTP
        # -------------------------------------------------

        otp = str(
            random.randint(
                100000,
                999999
            )
        )


        expires_at = datetime.now() + timedelta(
            minutes=10
        )


        # -------------------------------------------------
        # DELETE OLD OTP
        # -------------------------------------------------

        cursor.execute(
            """
            DELETE FROM registration_otps
            WHERE user_id = %s
            """,
            (
                user_id,
            )
        )


        # -------------------------------------------------
        # INSERT NEW OTP
        # -------------------------------------------------

        cursor.execute(
            """
            INSERT INTO registration_otps
            (
                user_id,
                otp,
                expires_at,
                verified
            )
            VALUES
            (
                %s,
                %s,
                %s,
                FALSE
            )
            """,
            (
                user_id,
                otp,
                expires_at
            )
        )


        # -------------------------------------------------
        # SEND EMAIL
        # -------------------------------------------------

        send_registration_otp_email(
            email,
            full_name,
            otp,
            "Technician",
            expires_at
        )


        # -------------------------------------------------
        # COMMIT
        # -------------------------------------------------

        connection.commit()


        # -------------------------------------------------
        # SAVE SESSION
        # -------------------------------------------------

        session["registration_user_id"] = user_id

        session["registration_email"] = email

        session["registration_role"] = "technician"


        print(
            "Technician registration OTP sent to:",
            email
        )

        print(
            "OTP: [HIDDEN]"
        )


        return redirect(
            url_for(
                "verify_registration"
            )
        )


    except mysql.connector.Error as error:

        if connection:

            connection.rollback()


        print(
            "TECHNICIAN DATABASE ERROR:"
        )

        print(error)


        flash(
            "Technician registration failed. Check terminal.",
            "error"
        )


        return redirect(
            url_for("register")
        )


    except Exception as error:

        if connection:

            connection.rollback()


        print(
            "TECHNICIAN REGISTRATION ERROR:"
        )

        print(error)


        flash(
            "Unable to send verification OTP. Please try again.",
            "error"
        )


        return redirect(
            url_for("register")
        )


    finally:

        if cursor:

            cursor.close()

        if connection:

            connection.close()

# =========================================================
# CUSTOMER DASHBOARD
# =========================================================

@app.route("/customer/dashboard", methods=["GET"])
def customer_dashboard():

    # -----------------------------------------------------
    # LOGIN CHECK
    # -----------------------------------------------------

    if "user_id" not in session:

        flash(
            "Please login to access your dashboard.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    # -----------------------------------------------------
    # CUSTOMER ROLE CHECK
    # -----------------------------------------------------

    if session.get(
        "role",
        ""
    ).strip().lower() != "customer":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    # -----------------------------------------------------
    # IMPORTANT:
    # GET ACTUAL CUSTOMER ID
    #
    # Do NOT use session["user_id"] directly here.
    # -----------------------------------------------------

    user_id = session.get("user_id")

    customer_id = get_customer_id_from_user_id(
        user_id
    )

    # -----------------------------------------------------
    # CUSTOMER ID CHECK
    # -----------------------------------------------------

    if not customer_id:

        flash(
            "Customer account information could not be found.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    connection = None
    cursor = None

    try:

        # -------------------------------------------------
        # DATABASE CONNECTION
        # -------------------------------------------------

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        # =================================================
        # GET CUSTOMER INFORMATION
        # =================================================

        cursor.execute(
            """
            SELECT
                u.id,
                u.full_name,
                u.email,
                u.phone,
                u.role,
                c.id AS customer_id,
                c.city,
                c.pincode,
                c.address

            FROM users u

            LEFT JOIN customers c
                ON u.id = c.user_id

            WHERE u.id = %s
              AND LOWER(TRIM(u.role)) = 'customer'

            LIMIT 1
            """,
            (
                user_id,
            )
        )

        customer = cursor.fetchone()

        # -------------------------------------------------
        # CUSTOMER NOT FOUND
        # -------------------------------------------------

        if not customer:

            session.clear()

            flash(
                "Customer account could not be found.",
                "error"
            )

            return redirect(
                url_for("login")
            )

        # -------------------------------------------------
        # UPDATE SESSION
        # -------------------------------------------------

        session["full_name"] = customer["full_name"]
        session["email"] = customer["email"]

        # =================================================
        # 1. TOTAL DEVICES
        # =================================================

        cursor.execute(
            """
            SELECT
                COUNT(*) AS total_devices

            FROM devices

            WHERE customer_id = %s
            """,
            (
                customer_id,
            )
        )

        device_result = cursor.fetchone()

        total_devices = int(
            device_result["total_devices"] or 0
        )

        # =================================================
        # 2. ACTIVE REPAIR REQUESTS
        # =================================================

        cursor.execute(
            """
            SELECT
                COUNT(*) AS active_requests

            FROM repair_requests

            WHERE customer_id = %s

              AND LOWER(TRIM(status)) IN (
                  'pending',
                  'accepted',
                  'in progress'
              )
            """,
            (
                customer_id,
            )
        )

        active_result = cursor.fetchone()

        active_requests = int(
            active_result["active_requests"] or 0
        )

        # =================================================
        # 3. COMPLETED REPAIRS
        # =================================================

        cursor.execute(
            """
            SELECT
                COUNT(*) AS completed_repairs

            FROM repair_requests

            WHERE customer_id = %s

              AND LOWER(TRIM(status)) = 'completed'
            """,
            (
                customer_id,
            )
        )

        completed_result = cursor.fetchone()

        completed_repairs = int(
            completed_result["completed_repairs"] or 0
        )

        # =================================================
        # 4. PENDING SERVICE REVIEWS
        # =================================================

        cursor.execute(
            """
            SELECT
                COUNT(*) AS pending_reviews

            FROM repair_requests rr

            LEFT JOIN service_reviews sr
                ON sr.repair_request_id = rr.id
               AND sr.customer_id = rr.customer_id

            WHERE rr.customer_id = %s

              AND LOWER(TRIM(rr.status)) = 'completed'

              AND sr.id IS NULL
            """,
            (
                customer_id,
            )
        )

        pending_review_result = cursor.fetchone()

        service_reviews = int(
            pending_review_result["pending_reviews"] or 0
        )

        # =================================================
        # 5. UNREAD CUSTOMER NOTIFICATIONS
        #
        # IMPORTANT:
        # Notification table should use the CUSTOMER'S
        # actual notification owner ID.
        # =================================================

        cursor.execute(
            """
            SELECT
                COUNT(*) AS unread

            FROM notifications

            WHERE user_id = %s
              AND is_read = 0
            """,
            (
                user_id,
            )
        )

        unread_result = cursor.fetchone()

        unread_notifications = int(
            unread_result["unread"] or 0
        )

        # =================================================
        # DEBUG
        # =================================================

        print("\n====================================")
        print("CUSTOMER DASHBOARD COUNTS")
        print("USER ID           :", user_id)
        print("CUSTOMER ID       :", customer_id)
        print("TOTAL DEVICES     :", total_devices)
        print("ACTIVE REQUESTS   :", active_requests)
        print("COMPLETED REPAIRS :", completed_repairs)
        print("PENDING REVIEWS   :", service_reviews)
        print("UNREAD NOTIFS     :", unread_notifications)
        print("====================================")

        # =================================================
        # OPEN DASHBOARD
        # =================================================

        return render_template(
            "customer_dashboard.html",

            customer=customer,

            full_name=customer["full_name"],

            email=customer["email"],

            total_devices=total_devices,

            active_requests=active_requests,

            completed_repairs=completed_repairs,

            service_reviews=service_reviews,

            unread_notifications=unread_notifications
        )

    # =====================================================
    # MYSQL ERROR
    # =====================================================

    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("CUSTOMER DASHBOARD MYSQL ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to load customer dashboard.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    # =====================================================
    # GENERAL ERROR
    # =====================================================

    except Exception as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("CUSTOMER DASHBOARD ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to load customer dashboard.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    # =====================================================
    # CLOSE DATABASE
    # =====================================================

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()



# =========================================================
# CUSTOMER - REPAIR OVERVIEW
# =========================================================

@app.route("/customer/repair-overview", methods=["GET"])
def repair_overview():

    # =====================================================
    # LOGIN CHECK
    # =====================================================

    if "user_id" not in session:

        flash(
            "Please login to view your repair overview.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    # =====================================================
    # CUSTOMER ROLE CHECK
    # =====================================================

    if session.get(
        "role",
        ""
    ).strip().lower() != "customer":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    # =====================================================
    # GET ACTUAL CUSTOMER ID
    # =====================================================

    customer_id = get_customer_id_from_user_id(
        session.get("user_id")
    )

    if not customer_id:

        flash(
            "Customer account information could not be found.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    # -----------------------------------------------------
    # SELECTED FILTER
    # -----------------------------------------------------

    selected_status = request.args.get(
        "status",
        "all"
    ).strip()

    connection = None
    cursor = None

    try:

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        # =================================================
        # GET CURRENT CUSTOMER'S REPAIR REQUESTS
        # =================================================

        cursor.execute(
            """
            SELECT
                rr.id,
                rr.customer_id,
                rr.device_id,
                rr.service_name,
                rr.problem_description,
                rr.status,
                rr.requested_at,

                d.device_type,
                d.brand,
                d.model,
                d.serial_number

            FROM repair_requests rr

            LEFT JOIN devices d
                ON rr.device_id = d.id

            WHERE rr.customer_id = %s

            ORDER BY rr.requested_at DESC
            """,
            (
                customer_id,
            )
        )

        all_repair_requests = cursor.fetchall()

        # =================================================
        # CALCULATE COUNTS
        # =================================================

        total_requests = len(
            all_repair_requests
        )

        pending_requests = sum(
            1
            for repair in all_repair_requests
            if str(
                repair["status"] or ""
            ).strip().lower() == "pending"
        )

        accepted_requests = sum(
            1
            for repair in all_repair_requests
            if str(
                repair["status"] or ""
            ).strip().lower() == "accepted"
        )

        in_progress_requests = sum(
            1
            for repair in all_repair_requests
            if str(
                repair["status"] or ""
            ).strip().lower() == "in progress"
        )

        completed_requests = sum(
            1
            for repair in all_repair_requests
            if str(
                repair["status"] or ""
            ).strip().lower() == "completed"
        )

        cancelled_requests = sum(
            1
            for repair in all_repair_requests
            if str(
                repair["status"] or ""
            ).strip().lower() == "cancelled"
        )

        # =================================================
        # FILTER
        # =================================================

        normalized_status = selected_status.lower()

        if normalized_status == "pending":

            repair_requests = [
                repair
                for repair in all_repair_requests
                if str(
                    repair["status"] or ""
                ).strip().lower() == "pending"
            ]

        elif normalized_status == "active":

            repair_requests = [
                repair
                for repair in all_repair_requests
                if str(
                    repair["status"] or ""
                ).strip().lower()
                in (
                    "pending",
                    "accepted",
                    "in progress"
                )
            ]

        elif normalized_status == "completed":

            repair_requests = [
                repair
                for repair in all_repair_requests
                if str(
                    repair["status"] or ""
                ).strip().lower() == "completed"
            ]

        else:

            repair_requests = all_repair_requests

        # =================================================
        # PAGE TITLE
        # =================================================

        if normalized_status == "pending":

            overview_title = "Pending Repair Requests"

            overview_description = (
                "View all your repair requests that are waiting for technician action."
            )

        elif normalized_status == "active":

            overview_title = "Active Requests"

            overview_description = (
                "Track all your current repair requests that are pending, accepted, or in progress."
            )

        elif normalized_status == "completed":

            overview_title = "Completed Repairs"

            overview_description = (
                "View your successfully completed repair requests."
            )

        else:

            overview_title = "Total Requests"

            overview_description = (
                "Track and manage all your repair requests in one place."
            )

        # =================================================
        # DEBUG
        # =================================================

        print("\n====================================")
        print("CUSTOMER REPAIR OVERVIEW")
        print("CUSTOMER ID       :", customer_id)
        print("TOTAL REQUESTS    :", total_requests)
        print("PENDING           :", pending_requests)
        print("ACCEPTED          :", accepted_requests)
        print("IN PROGRESS       :", in_progress_requests)
        print("COMPLETED         :", completed_requests)
        print("CANCELLED         :", cancelled_requests)
        print("FILTER            :", selected_status)
        print("====================================")

        # =================================================
        # OPEN PAGE
        # =================================================

        return render_template(
            "repair_overview.html",

            repair_requests=repair_requests,

            total_requests=total_requests,

            pending_requests=pending_requests,

            accepted_requests=accepted_requests,

            in_progress_requests=in_progress_requests,

            completed_requests=completed_requests,

            cancelled_requests=cancelled_requests,

            selected_status=selected_status,

            overview_title=overview_title,

            overview_description=overview_description,

            full_name=session.get(
                "full_name",
                "Customer"
            )
        )

    # =====================================================
    # MYSQL ERROR
    # =====================================================

    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("REPAIR OVERVIEW MYSQL ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to load repair overview.",
            "error"
        )

        return redirect(
            url_for("customer_dashboard")
        )

    # =====================================================
    # GENERAL ERROR
    # =====================================================

    except Exception as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("REPAIR OVERVIEW ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to load repair overview.",
            "error"
        )

        return redirect(
            url_for("customer_dashboard")
        )

    # =====================================================
    # CLOSE DATABASE
    # =====================================================

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()


# =========================================================
# CUSTOMER - REPAIR HISTORY
# =========================================================

@app.route("/customer/repair-history", methods=["GET"])
def repair_history():

    # =====================================================
    # LOGIN CHECK
    # =====================================================

    if "user_id" not in session:

        flash(
            "Please login to view your repair history.",
            "error"
        )

        return redirect(
            url_for("login")
        )


    # =====================================================
    # CUSTOMER ROLE CHECK
    # =====================================================

    if session.get("role", "").strip().lower() != "customer":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(
            url_for("login")
        )


    # =====================================================
    # CUSTOMER ID
    # =====================================================

    customer_id = get_customer_id_from_user_id(session.get("user_id"))


    # =====================================================
    # SELECTED FILTER
    #
    # all
    # completed
    # active
    # cancelled
    # =====================================================

    selected_status = request.args.get(
        "status",
        "all"
    ).strip().lower()


    connection = None
    cursor = None


    try:

        # =================================================
        # DATABASE CONNECTION
        # =================================================

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )


        # =================================================
        # GET ALL REPAIR REQUESTS
        # FOR CURRENT CUSTOMER
        # =================================================

        cursor.execute(
            """
            SELECT
                rr.id,
                rr.customer_id,
                rr.device_id,
                rr.service_name,
                rr.problem_description,
                rr.status,
                rr.requested_at,

                d.device_type,
                d.brand,
                d.model,
                d.serial_number

            FROM repair_requests rr

            LEFT JOIN devices d
                ON rr.device_id = d.id

            WHERE rr.customer_id = %s

            ORDER BY rr.requested_at DESC
            """,
            (
                customer_id,
            )
        )


        all_repair_history = cursor.fetchall()


        # =================================================
        # NORMALIZE STATUS
        #
        # This prevents problems caused by:
        # Completed / completed / COMPLETED
        # Accepted / accepted
        # In Progress / in progress
        # Cancelled / cancelled
        # =================================================

        for repair in all_repair_history:

            if repair.get("status"):

                repair["status_normalized"] = (
                    str(repair["status"])
                    .strip()
                    .lower()
                )

            else:

                repair["status_normalized"] = ""


        # =================================================
        # OVERALL COUNTS
        # =================================================

        total_repairs = len(
            all_repair_history
        )


        completed_repairs = sum(
            1
            for repair in all_repair_history
            if repair["status_normalized"] == "completed"
        )


        active_repairs = sum(
            1
            for repair in all_repair_history
            if repair["status_normalized"] in (
                "accepted",
                "in progress"
            )
        )


        cancelled_repairs = sum(
            1
            for repair in all_repair_history
            if repair["status_normalized"] == "cancelled"
        )


        # =================================================
        # FILTER HISTORY
        # =================================================

        if selected_status == "completed":

            repair_history_data = [

                repair

                for repair in all_repair_history

                if repair["status_normalized"] == "completed"

            ]


        elif selected_status == "active":

            repair_history_data = [

                repair

                for repair in all_repair_history

                if repair["status_normalized"] in (
                    "accepted",
                    "in progress"
                )

            ]


        elif selected_status == "cancelled":

            repair_history_data = [

                repair

                for repair in all_repair_history

                if repair["status_normalized"] == "cancelled"

            ]


        else:

            # ALL REPAIR HISTORY

            repair_history_data = all_repair_history


        # =================================================
        # PAGE TITLE
        # =================================================

        if selected_status == "completed":

            history_title = "Completed Repairs"

            history_description = (
                "View all successfully completed repair services."
            )


        elif selected_status == "active":

            history_title = "Active Repairs"

            history_description = (
                "Track repair services that are currently accepted or in progress."
            )


        elif selected_status == "cancelled":

            history_title = "Cancelled Repairs"

            history_description = (
                "View repair requests that were cancelled."
            )


        else:

            history_title = "Repair History"

            history_description = (
                "View and track all your previous repair requests in one place."
            )


        # =================================================
        # RENDER PAGE
        # =================================================

        return render_template(

            "repair_history.html",

            repair_history=repair_history_data,

            total_repairs=total_repairs,

            completed_repairs=completed_repairs,

            active_repairs=active_repairs,

            cancelled_repairs=cancelled_repairs,

            selected_status=selected_status,

            history_title=history_title,

            history_description=history_description,

            full_name=session.get(
                "full_name",
                "Customer"
            )

        )


    # =====================================================
    # MYSQL ERROR
    # =====================================================

    except mysql.connector.Error as error:

        if connection:

            connection.rollback()


        print("\n====================================")
        print("REPAIR HISTORY MYSQL ERROR")
        print(error)
        print("====================================")


        flash(
            "Unable to load repair history.",
            "error"
        )


        return redirect(
            url_for("customer_dashboard")
        )


    # =====================================================
    # GENERAL ERROR
    # =====================================================

    except Exception as error:

        if connection:

            connection.rollback()


        print("\n====================================")
        print("REPAIR HISTORY ERROR")
        print(error)
        print("====================================")


        flash(
            "Unable to load repair history.",
            "error"
        )


        return redirect(
            url_for("customer_dashboard")
        )


    # =====================================================
    # CLOSE DATABASE
    # =====================================================

    finally:

        if cursor:

            cursor.close()


        if connection:

            connection.close()


# =========================================================
# CUSTOMER - NOTIFICATIONS
# =========================================================

@app.route(
    "/customer/notifications",
    methods=["GET"]
)
def customer_notifications():

    # =====================================================
    # LOGIN CHECK
    # =====================================================

    if "user_id" not in session:

        flash(
            "Please login first.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    # =====================================================
    # CUSTOMER ROLE CHECK
    # =====================================================

    if session.get(
        "role",
        ""
    ).strip().lower() != "customer":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    # =====================================================
    # IMPORTANT
    # notifications.user_id = users.id
    #
    # Therefore session["user_id"] is used directly.
    # =====================================================

    user_id = session["user_id"]

    connection = None
    cursor = None

    try:

        # =================================================
        # DATABASE CONNECTION
        # =================================================

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        # =================================================
        # FILTER
        # =================================================

        status = request.args.get(
            "status",
            "all"
        ).strip().lower()

        if status not in (
            "all",
            "unread"
        ):

            status = "all"

        # =================================================
        # TOTAL NOTIFICATIONS
        # =================================================

        cursor.execute(
            """
            SELECT COUNT(*) AS total
            FROM notifications
            WHERE user_id = %s
            """,
            (
                user_id,
            )
        )

        result = cursor.fetchone()

        total_notifications = int(
            result["total"]
            if result
            else 0
        )

        # =================================================
        # UNREAD NOTIFICATIONS
        # =================================================

        cursor.execute(
            """
            SELECT COUNT(*) AS unread
            FROM notifications
            WHERE user_id = %s
              AND is_read = 0
            """,
            (
                user_id,
            )
        )

        result = cursor.fetchone()

        unread_notifications = int(
            result["unread"]
            if result
            else 0
        )

        # =================================================
        # GET NOTIFICATIONS
        #
        # IMPORTANT:
        # service_type is joined from repair_requests.
        # No extra comma before FROM.
        # =================================================

        if status == "unread":

            cursor.execute(
                """
                SELECT
                    n.id,
                    n.user_id,
                    n.request_id,
                    n.title,
                    n.message,
                    n.is_read,
                    n.created_at,
                    rr.service_type
                FROM notifications AS n
                LEFT JOIN repair_requests AS rr
                    ON n.request_id = rr.id
                WHERE n.user_id = %s
                  AND n.is_read = 0
                ORDER BY
                    n.request_id DESC,
                    
                    CASE
                        WHEN n.title = 'Payment Receipt Received'
                            THEN 1

                        WHEN n.title = 'Review Pending'
                            THEN 2

                        WHEN n.title = 'Repair Completed'
                            THEN 3

                        WHEN n.title = 'Repair Started'
                            THEN 4

                        WHEN n.title = 'Technician Arrived'
                            THEN 5

                        WHEN n.title = 'Technician On the Way'
                            THEN 6

                        WHEN n.title = 'Device Received'
                            THEN 7

                        WHEN n.title = 'Repair Request Accepted'
                            THEN 8

                        WHEN n.title = 'Request Submitted'
                            THEN 9

                        ELSE 10
                    END ASC,
                    n.created_at DESC,
                    n.id DESC
                """,
                (
                    user_id,
                )
            )

        else:

            cursor.execute(
                """
                SELECT
                    n.id,
                    n.user_id,
                    n.request_id,
                    n.title,
                    n.message,
                    n.is_read,
                    n.created_at,
                    rr.service_type
                FROM notifications AS n
                LEFT JOIN repair_requests AS rr
                    ON n.request_id = rr.id
                WHERE n.user_id = %s
                    AND n.is_read = 0
                ORDER BY
                    n.request_id DESC,
                    CASE
                        WHEN n.title = 'Payment Receipt Received'
                            THEN 1

                        WHEN n.title = 'Review Pending' 
                            THEN 2

                        WHEN n.title = 'Repair Completed' 
                            THEN 3

                        WHEN n.title = 'Repair Started' 
                            THEN 4

                        WHEN n.title = 'Technician Arrived' 
                            THEN 5

                        WHEN n.title = 'Technician On the Way' 
                            THEN 6

                        WHEN n.title = 'Device Received' 
                            THEN 7

                        WHEN n.title = 'Repair Request Accepted' 
                            THEN 8
                        
                        WHEN n.title = 'Request Submitted' 
                            THEN 9

                        ELSE 10
                    END ASC,
                    n.created_at DESC,
                    n.id DESC
                """,
                (
                    user_id,
                )
            )

        notifications = cursor.fetchall() or []

        # =================================================
        # DEBUG
        # =================================================

        print(
            "\n===================================="
        )

        print(
            "CUSTOMER NOTIFICATIONS"
        )

        print(
            "USER ID :",
            user_id
        )

        print(
            "FILTER :",
            status
        )

        print(
            "TOTAL :",
            total_notifications
        )

        print(
            "UNREAD :",
            unread_notifications
        )

        print(
            "DISPLAYED :",
            len(notifications)
        )

        print(
            "===================================="
        )

        for notification in notifications:

            print(
                "ID :",
                notification["id"],
                "| REQUEST ID :",
                notification["request_id"],
                "| TYPE :",
                notification.get("service_type"),
                "| TITLE :",
                notification["title"],
                "| READ :",
                notification["is_read"]
            )

        # =================================================
        # OPEN CUSTOMER NOTIFICATION PAGE
        # =================================================

        return render_template(
            "customer_notifications.html",

            notifications=notifications,

            total_notifications=total_notifications,

            unread_notifications=unread_notifications,

            selected_status=status,

            full_name=session.get(
                "full_name",
                "Customer"
            )
        )

    # =====================================================
    # MYSQL ERROR
    # =====================================================

    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print(
            "\n===================================="
        )

        print(
            "CUSTOMER NOTIFICATIONS MYSQL ERROR"
        )

        print(
            error
        )

        print(
            "===================================="
        )

        flash(
            "Unable to load notifications.",
            "error"
        )

        return redirect(
            url_for("customer_dashboard")
        )

    # =====================================================
    # GENERAL ERROR
    # =====================================================

    except Exception as error:

        if connection:
            connection.rollback()

        print(
            "\n===================================="
        )

        print(
            "CUSTOMER NOTIFICATIONS ERROR"
        )

        print(
            error
        )

        print(
            "===================================="
        )

        flash(
            "Unable to load notifications.",
            "error"
        )

        return redirect(
            url_for("customer_dashboard")
        )

    # =====================================================
    # CLOSE DATABASE
    # =====================================================

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()
# =========================================================
# CUSTOMER - MARK ALL NOTIFICATIONS AS READ
# =========================================================

@app.route(
    "/customer/notifications/mark-all-read",
    methods=["POST"]
)
def mark_all_customer_notifications_as_read():

    # LOGIN CHECK
    if "user_id" not in session:

        flash(
            "Please login first.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    # CUSTOMER ROLE CHECK
    if session.get(
        "role",
        ""
    ).strip().lower() != "customer":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    connection = None
    cursor = None

    try:

        connection = get_db_connection()

        cursor = connection.cursor()

        user_id = session["user_id"]

        # MARK ONLY THIS CUSTOMER'S
        # NOTIFICATIONS AS READ

        cursor.execute(
            """
            UPDATE notifications
            SET is_read = 1
            WHERE user_id = %s
              AND is_read = 0
            """,
            (
                user_id,
            )
        )

        connection.commit()

        flash(
            "All notifications marked as read.",
            "success"
        )

        return redirect(
            url_for("customer_notifications")
        )

    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("MARK ALL CUSTOMER NOTIFICATIONS ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to mark notifications as read.",
            "error"
        )

        return redirect(
            url_for("customer_notifications")
        )

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()

            # =========================================================
# CUSTOMER - CLEAR ALL NOTIFICATIONS
# =========================================================

@app.route(
    "/customer/notifications/clear-all",
    methods=["POST"]
)
def clear_all_customer_notifications():

    # LOGIN CHECK
    if "user_id" not in session:

        flash(
            "Please login first.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    # CUSTOMER ROLE CHECK
    if session.get(
        "role",
        ""
    ).strip().lower() != "customer":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    connection = None
    cursor = None

    try:

        connection = get_db_connection()

        cursor = connection.cursor()

        user_id = session["user_id"]

        # DELETE ONLY THIS CUSTOMER'S
        # NOTIFICATIONS

        cursor.execute(
            """
            DELETE FROM notifications
            WHERE user_id = %s
            """,
            (
                user_id,
            )
        )

        connection.commit()

        flash(
            "All notifications cleared.",
            "success"
        )

        return redirect(
            url_for("customer_notifications")
        )

    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("CLEAR ALL CUSTOMER NOTIFICATIONS ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to clear notifications.",
            "error"
        )

        return redirect(
            url_for("customer_notifications")
        )

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()
            
# =========================================================
# CUSTOMER - SETTINGS
# =========================================================

@app.route("/customer/settings", methods=["GET"])
def customer_settings():

    # -----------------------------------------------------
    # LOGIN CHECK
    # -----------------------------------------------------

    if "user_id" not in session:

        flash(
            "Please login to access your settings.",
            "error"
        )

        return redirect(
            url_for("login")
        )


    # -----------------------------------------------------
    # CUSTOMER ROLE CHECK
    # -----------------------------------------------------

    if session.get(
        "role",
        ""
    ).strip().lower() != "customer":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(
            url_for("login")
        )


    # -----------------------------------------------------
    # GET CUSTOMER INFORMATION
    # -----------------------------------------------------

    customer_id = session.get("user_id")

    connection = None
    cursor = None

    try:

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        cursor.execute(
            """
            SELECT
                id,
                full_name,
                email,
                phone,
                role
            FROM users
            WHERE id = %s
            AND LOWER(TRIM(role)) = 'customer'
            LIMIT 1
            """,
            (
                customer_id,
            )
        )

        customer = cursor.fetchone()


        # -------------------------------------------------
        # CUSTOMER NOT FOUND
        # -------------------------------------------------

        if not customer:

            session.clear()

            flash(
                "Customer account could not be found.",
                "error"
            )

            return redirect(
                url_for("login")
            )


        # -------------------------------------------------
        # UPDATE SESSION INFORMATION
        # -------------------------------------------------

        session["full_name"] = customer["full_name"]

        session["email"] = customer["email"]


        # -------------------------------------------------
        # OPEN SETTINGS PAGE
        # -------------------------------------------------

        return render_template(
            "customer_settings.html",
            customer=customer,
            full_name=customer["full_name"],
            email=customer["email"]
        )


    # =====================================================
    # MYSQL ERROR
    # =====================================================

    except mysql.connector.Error as error:

        if connection:

            connection.rollback()


        print("\n====================================")
        print("CUSTOMER SETTINGS MYSQL ERROR")
        print(error)
        print("====================================")


        flash(
            "Unable to load settings.",
            "error"
        )

        return redirect(
            url_for("customer_dashboard")
        )


    # =====================================================
    # GENERAL ERROR
    # =====================================================

    except Exception as error:

        if connection:

            connection.rollback()


        print("\n====================================")
        print("CUSTOMER SETTINGS ERROR")
        print(error)
        print("====================================")


        flash(
            "Unable to load settings.",
            "error"
        )

        return redirect(
            url_for("customer_dashboard")
        )


    # =====================================================
    # CLOSE DATABASE
    # =====================================================

    finally:

        if cursor:

            cursor.close()


        if connection:

            connection.close()

# =========================================================
# CUSTOMER - CHANGE PASSWORD
# =========================================================

@app.route("/customer/change-password", methods=["GET", "POST"])
def change_password():

    # -----------------------------------------------------
    # LOGIN CHECK
    # -----------------------------------------------------

    if "user_id" not in session:

        flash(
            "Please login to change your password.",
            "error"
        )

        return redirect(
            url_for("login")
        )


    # -----------------------------------------------------
    # CUSTOMER ROLE CHECK
    # -----------------------------------------------------

    if session.get(
        "role",
        ""
    ).strip().lower() != "customer":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(
            url_for("login")
        )


    customer_id = session.get("user_id")


    # -----------------------------------------------------
    # POST - CHANGE PASSWORD
    # -----------------------------------------------------

    if request.method == "POST":

        current_password = request.form.get(
            "current_password",
            ""
        ).strip()

        new_password = request.form.get(
            "new_password",
            ""
        ).strip()

        confirm_password = request.form.get(
            "confirm_password",
            ""
        ).strip()


        # -------------------------------------------------
        # VALIDATION
        # -------------------------------------------------

        if not current_password:

            flash(
                "Please enter your current password.",
                "error"
            )

            return redirect(
                url_for("change_password")
            )


        if not new_password:

            flash(
                "Please enter your new password.",
                "error"
            )

            return redirect(
                url_for("change_password")
            )


        if not confirm_password:

            flash(
                "Please confirm your new password.",
                "error"
            )

            return redirect(
                url_for("change_password")
            )


        if new_password != confirm_password:

            flash(
                "New password and confirm password do not match.",
                "error"
            )

            return redirect(
                url_for("change_password")
            )


        if len(new_password) < 6:

            flash(
                "Password must contain at least 6 characters.",
                "error"
            )

            return redirect(
                url_for("change_password")
            )


        if current_password == new_password:

            flash(
                "New password must be different from your current password.",
                "error"
            )

            return redirect(
                url_for("change_password")
            )


        connection = None
        cursor = None


        try:

            # -------------------------------------------------
            # DATABASE CONNECTION
            # -------------------------------------------------

            connection = get_db_connection()

            cursor = connection.cursor(
                dictionary=True
            )


            # -------------------------------------------------
            # GET CUSTOMER PASSWORD
            # -------------------------------------------------

            cursor.execute(
                """
                SELECT
                    id,
                    password_hash
                FROM users
                WHERE id = %s
                AND LOWER(TRIM(role)) = 'customer'
                LIMIT 1
                """,
                (
                    customer_id,
                )
            )


            customer = cursor.fetchone()


            # -------------------------------------------------
            # CUSTOMER NOT FOUND
            # -------------------------------------------------

            if not customer:

                session.clear()

                flash(
                    "Customer account could not be found.",
                    "error"
                )

                return redirect(
                    url_for("login")
                )


            # -------------------------------------------------
            # VERIFY CURRENT PASSWORD
            # -------------------------------------------------

            if not check_password_hash(
                customer["password_hash"],
                current_password
            ):

                flash(
                    "Current password is incorrect.",
                    "error"
                )

                return redirect(
                    url_for("change_password")
                )


            # -------------------------------------------------
            # CREATE NEW PASSWORD HASH
            # -------------------------------------------------

            new_password_hash = generate_password_hash(
                new_password
            )


            # -------------------------------------------------
            # UPDATE PASSWORD
            # -------------------------------------------------

            cursor.execute(
                """
                UPDATE users
                SET password_hash = %s
                WHERE id = %s
                AND LOWER(TRIM(role)) = 'customer'
                """,
                (
                    new_password_hash,
                    customer_id
                )
            )


            connection.commit()


            # -------------------------------------------------
            # SUCCESS
            # -------------------------------------------------

            flash(
                "Your password has been changed successfully.",
                "success"
            )

            return redirect(
                url_for("customer_settings")
            )


        # -----------------------------------------------------
        # MYSQL ERROR
        # -----------------------------------------------------

        except mysql.connector.Error as error:

            if connection:

                connection.rollback()


            print("\n====================================")
            print("CHANGE PASSWORD MYSQL ERROR")
            print(error)
            print("====================================")


            flash(
                "Unable to change password.",
                "error"
            )


            return redirect(
                url_for("change_password")
            )


        # -----------------------------------------------------
        # GENERAL ERROR
        # -----------------------------------------------------

        except Exception as error:

            if connection:

                connection.rollback()


            print("\n====================================")
            print("CHANGE PASSWORD ERROR")
            print(error)
            print("====================================")


            flash(
                "Something went wrong while changing your password.",
                "error"
            )


            return redirect(
                url_for("change_password")
            )


        # -----------------------------------------------------
        # CLOSE DATABASE
        # -----------------------------------------------------

        finally:

            if cursor:

                cursor.close()


            if connection:

                connection.close()


    # -----------------------------------------------------
    # GET - OPEN CHANGE PASSWORD PAGE
    # -----------------------------------------------------

    return render_template(
        "change_password.html",
        full_name=session.get(
            "full_name",
            "Customer"
        )
    )


# =========================================================
# CUSTOMER - NOTIFICATION PREFERENCES
# =========================================================

@app.route(
    "/customer/notification-preferences",
    methods=["GET", "POST"]
)
def notification_preferences():

    # -----------------------------------------------------
    # LOGIN CHECK
    # -----------------------------------------------------

    if "user_id" not in session:

        flash(
            "Please login to manage notification preferences.",
            "error"
        )

        return redirect(
            url_for("login")
        )


    # -----------------------------------------------------
    # CUSTOMER ROLE CHECK
    # -----------------------------------------------------

    if session.get(
        "role",
        ""
    ).strip().lower() != "customer":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(
            url_for("login")
        )


    customer_id = session.get("user_id")

    connection = None
    cursor = None


    try:

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )


        # -------------------------------------------------
        # POST - SAVE PREFERENCES
        # -------------------------------------------------

        if request.method == "POST":

            repair_updates = 1 if request.form.get(
                "repair_updates"
            ) else 0

            account_updates = 1 if request.form.get(
                "account_updates"
            ) else 0


            # Check existing preferences

            cursor.execute(
                """
                SELECT id
                FROM customer_notification_preferences
                WHERE user_id = %s
                LIMIT 1
                """,
                (
                    customer_id,
                )
            )

            existing = cursor.fetchone()


            # ---------------------------------------------
            # UPDATE EXISTING
            # ---------------------------------------------

            if existing:

                cursor.execute(
                    """
                    UPDATE customer_notification_preferences

                    SET
                        repair_updates = %s,
                        account_updates = %s

                    WHERE user_id = %s
                    """,
                    (
                        repair_updates,
                        account_updates,
                        customer_id
                    )
                )


            # ---------------------------------------------
            # CREATE NEW
            # ---------------------------------------------

            else:

                cursor.execute(
                    """
                    INSERT INTO customer_notification_preferences
                    (
                        user_id,
                        repair_updates,
                        account_updates
                    )

                    VALUES
                    (
                        %s,
                        %s,
                        %s
                    )
                    """,
                    (
                        customer_id,
                        repair_updates,
                        account_updates
                    )
                )


            connection.commit()


            flash(
                "Notification preferences saved successfully.",
                "success"
            )


            return redirect(
                url_for(
                    "notification_preferences"
                )
            )


        # -------------------------------------------------
        # GET - LOAD PREFERENCES
        # -------------------------------------------------

        cursor.execute(
            """
            SELECT
                repair_updates,
                account_updates

            FROM customer_notification_preferences

            WHERE user_id = %s

            LIMIT 1
            """,
            (
                customer_id,
            )
        )

        preferences = cursor.fetchone()


        # -------------------------------------------------
        # DEFAULT VALUES
        # -------------------------------------------------

        if not preferences:

            preferences = {
                "repair_updates": 1,
                "account_updates": 1
            }


        # -------------------------------------------------
        # OPEN PAGE
        # -------------------------------------------------

        return render_template(
            "notification_preferences.html",
            preferences=preferences,
            full_name=session.get(
                "full_name",
                "Customer"
            )
        )


    except mysql.connector.Error as error:

        if connection:
            connection.rollback()


        print("\n====================================")
        print("NOTIFICATION PREFERENCES MYSQL ERROR")
        print(error)
        print("====================================")


        flash(
            "Unable to save notification preferences.",
            "error"
        )


        return redirect(
            url_for("customer_settings")
        )


    except Exception as error:

        if connection:
            connection.rollback()


        print("\n====================================")
        print("NOTIFICATION PREFERENCES ERROR")
        print(error)
        print("====================================")


        flash(
            "Unable to load notification preferences.",
            "error"
        )


        return redirect(
            url_for("customer_settings")
        )


    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()
# =========================================================
# CUSTOMER - APPEARANCE SETTINGS
# =========================================================

@app.route(
    "/customer/appearance",
    methods=["GET", "POST"]
)
def appearance_settings():

    # -----------------------------------------------------
    # LOGIN CHECK
    # -----------------------------------------------------

    if "user_id" not in session:

        flash(
            "Please login to access appearance settings.",
            "error"
        )

        return redirect(
            url_for("login")
        )


    # -----------------------------------------------------
    # CUSTOMER ROLE CHECK
    # -----------------------------------------------------

    if session.get(
        "role",
        ""
    ).strip().lower() != "customer":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(
            url_for("login")
        )


    customer_id = session.get("user_id")

    connection = None
    cursor = None


    try:

        # =================================================
        # DATABASE CONNECTION
        # =================================================

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )


        # =================================================
        # POST - SAVE APPEARANCE
        # =================================================

        if request.method == "POST":

            theme = request.form.get(
                "theme",
                "system"
            ).strip().lower()


            # -------------------------------------------------
            # ALLOWED THEMES
            # -------------------------------------------------

            allowed_themes = [
                "light",
                "dark",
                "system"
            ]


            if theme not in allowed_themes:

                theme = "system"


            # -------------------------------------------------
            # CHECK EXISTING PREFERENCE
            # -------------------------------------------------

            cursor.execute(
                """
                SELECT
                    id
                FROM customer_appearance_preferences
                WHERE user_id = %s
                LIMIT 1
                """,
                (
                    customer_id,
                )
            )

            existing_preference = cursor.fetchone()


            # -------------------------------------------------
            # UPDATE EXISTING PREFERENCE
            # -------------------------------------------------

            if existing_preference:

                cursor.execute(
                    """
                    UPDATE customer_appearance_preferences
                    SET theme = %s
                    WHERE user_id = %s
                    """,
                    (
                        theme,
                        customer_id
                    )
                )


            # -------------------------------------------------
            # CREATE NEW PREFERENCE
            # -------------------------------------------------

            else:

                cursor.execute(
                    """
                    INSERT INTO customer_appearance_preferences
                    (
                        user_id,
                        theme
                    )
                    VALUES
                    (
                        %s,
                        %s
                    )
                    """,
                    (
                        customer_id,
                        theme
                    )
                )


            # -------------------------------------------------
            # SAVE
            # -------------------------------------------------

            connection.commit()


            print("\n====================================")
            print("CUSTOMER APPEARANCE UPDATED")
            print("USER ID :", customer_id)
            print("THEME   :", theme)
            print("====================================")


            flash(
                "Appearance preferences saved successfully.",
                "success"
            )


            return redirect(
                url_for("appearance_settings")
            )


        # =================================================
        # GET - LOAD CURRENT APPEARANCE
        # =================================================

        cursor.execute(
            """
            SELECT
                theme
            FROM customer_appearance_preferences
            WHERE user_id = %s
            LIMIT 1
            """,
            (
                customer_id,
            )
        )


        preference = cursor.fetchone()


        # -------------------------------------------------
        # DEFAULT THEME
        # -------------------------------------------------

        if preference:

            current_theme = preference["theme"]

        else:

            current_theme = "system"


        # =================================================
        # OPEN APPEARANCE PAGE
        # =================================================

        return render_template(
            "appearance_settings.html",
            current_theme=current_theme,
            full_name=session.get(
                "full_name",
                "Customer"
            )
        )


    # =====================================================
    # MYSQL ERROR
    # =====================================================

    except mysql.connector.Error as error:

        if connection:

            connection.rollback()


        print("\n====================================")
        print("CUSTOMER APPEARANCE MYSQL ERROR")
        print(error)
        print("====================================")


        flash(
            "Unable to save appearance settings.",
            "error"
        )


        return redirect(
            url_for("customer_settings")
        )


    # =====================================================
    # GENERAL ERROR
    # =====================================================

    except Exception as error:

        if connection:

            connection.rollback()


        print("\n====================================")
        print("CUSTOMER APPEARANCE ERROR")
        print(error)
        print("====================================")


        flash(
            "Something went wrong while loading appearance settings.",
            "error"
        )


        return redirect(
            url_for("customer_settings")
        )


    # =====================================================
    # CLOSE DATABASE
    # =====================================================

    finally:

        if cursor:

            cursor.close()


        if connection:

            connection.close()

# =========================================================
# CUSTOMER - MARK NOTIFICATION AS READ
# =========================================================

@app.route(
    "/customer/notifications/<int:notification_id>/read",
    methods=["POST"]
)
def mark_notification_as_read(notification_id):

    # =====================================================
    # LOGIN CHECK
    # =====================================================

    if "user_id" not in session:

        flash(
            "Please login to manage your notifications.",
            "error"
        )

        return redirect(
            url_for("login")
        )


    # =====================================================
    # CUSTOMER ROLE CHECK
    # =====================================================

    if session.get(
        "role",
        ""
    ).strip().lower() != "customer":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(
            url_for("login")
        )


    customer_id = session.get("user_id")

    connection = None
    cursor = None


    try:

        # =================================================
        # DATABASE CONNECTION
        # =================================================

        connection = get_db_connection()

        cursor = connection.cursor()


        # =================================================
        # MARK ONLY CUSTOMER'S OWN NOTIFICATION AS READ
        # =================================================

        cursor.execute(
            """
            UPDATE notifications

            SET is_read = 1

            WHERE id = %s
            AND user_id = %s
            """,
            (
                notification_id,
                customer_id
            )
        )


        connection.commit()


        # =================================================
        # RETURN TO NOTIFICATIONS
        # =================================================

        return redirect(
            url_for("customer_notifications")
        )


    # =====================================================
    # MYSQL ERROR
    # =====================================================

    except mysql.connector.Error as error:

        if connection:

            connection.rollback()


        print("\n====================================")
        print("MARK NOTIFICATION MYSQL ERROR")
        print(error)
        print("====================================")


        flash(
            "Unable to update notification.",
            "error"
        )


        return redirect(
            url_for("customer_notifications")
        )


    # =====================================================
    # GENERAL ERROR
    # =====================================================

    except Exception as error:

        if connection:

            connection.rollback()


        print("\n====================================")
        print("MARK NOTIFICATION ERROR")
        print(error)
        print("====================================")


        flash(
            "Unable to update notification.",
            "error"
        )


        return redirect(
            url_for("customer_notifications")
        )
    


    # =====================================================
    # CLOSE DATABASE
    # =====================================================

    finally:

        if cursor:

            cursor.close()


        if connection:

            connection.close()

# =========================================================
# CUSTOMER - SERVICE REVIEWS
# =========================================================

@app.route("/customer/service-reviews", methods=["GET"])
def service_reviews():

    # -----------------------------------------------------
    # LOGIN CHECK
    # -----------------------------------------------------

    if "user_id" not in session:

        flash(
            "Please login to view your service reviews.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    # -----------------------------------------------------
    # CUSTOMER ROLE CHECK
    # -----------------------------------------------------

    if session.get(
        "role",
        ""
    ).strip().lower() != "customer":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    # -----------------------------------------------------
    # GET ACTUAL CUSTOMER ID
    # -----------------------------------------------------

    customer_id = get_customer_id_from_user_id(
        session.get("user_id")
    )

    if not customer_id:

        flash(
            "Customer account information could not be found.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    connection = None
    cursor = None

    try:

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        # -------------------------------------------------
        # CURRENT VIEW
        # -------------------------------------------------

        view = request.args.get(
            "view",
            "all"
        ).strip().lower()

        allowed_views = [
            "all",
            "given",
            "pending"
        ]

        if view not in allowed_views:
            view = "all"

        # =================================================
        # GET CURRENT CUSTOMER'S COMPLETED REPAIRS
        # =================================================

        cursor.execute(
            """
            SELECT
                rr.id AS repair_request_id,
                rr.customer_id,
                rr.service_name,
                rr.problem_description,
                rr.status,
                rr.requested_at,

                d.device_type,
                d.brand,
                d.model,
                d.serial_number,

                sr.id AS review_id,
                sr.rating,
                sr.review_text,
                sr.created_at AS review_created_at

            FROM repair_requests rr

            LEFT JOIN devices d
                ON rr.device_id = d.id

            LEFT JOIN service_reviews sr
                ON sr.repair_request_id = rr.id
               AND sr.customer_id = rr.customer_id

            WHERE rr.customer_id = %s

              AND LOWER(TRIM(rr.status)) = 'completed'

            ORDER BY rr.requested_at DESC
            """,
            (
                customer_id,
            )
        )

        completed_repairs = cursor.fetchall()

        # =================================================
        # COUNTS
        # =================================================

        completed_count = len(
            completed_repairs
        )

        reviews_given = sum(
            1
            for repair in completed_repairs
            if repair["review_id"] is not None
        )

        pending_reviews = sum(
            1
            for repair in completed_repairs
            if repair["review_id"] is None
        )

        # =================================================
        # FILTER
        # =================================================

        if view == "given":

            visible_repairs = [
                repair
                for repair in completed_repairs
                if repair["review_id"] is not None
            ]

        elif view == "pending":

            visible_repairs = [
                repair
                for repair in completed_repairs
                if repair["review_id"] is None
            ]

        else:

            visible_repairs = completed_repairs

        # =================================================
        # FEEDBACK STATUS
        # =================================================

        feedback_status = (
            "Shared"
            if reviews_given > 0
            else "Not Shared"
        )

        # =================================================
        # DEBUG
        # =================================================

        print("\n====================================")
        print("CUSTOMER SERVICE REVIEWS")
        print("CUSTOMER ID      :", customer_id)
        print("COMPLETED        :", completed_count)
        print("REVIEWS GIVEN    :", reviews_given)
        print("PENDING REVIEWS  :", pending_reviews)
        print("CURRENT VIEW     :", view)
        print("====================================")

        # =================================================
        # OPEN PAGE
        # =================================================

        return render_template(
            "service_reviews.html",

            completed_repairs=visible_repairs,

            completed_count=completed_count,

            review_count=reviews_given,

            pending_review_count=pending_reviews,

            feedback_status=feedback_status,

            current_view=view,

            full_name=session.get(
                "full_name",
                "Customer"
            )
        )

    # =====================================================
    # MYSQL ERROR
    # =====================================================

    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("SERVICE REVIEWS MYSQL ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to load service reviews.",
            "error"
        )

        return redirect(
            url_for("customer_dashboard")
        )

    # =====================================================
    # GENERAL ERROR
    # =====================================================

    except Exception as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("SERVICE REVIEWS ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to load service reviews.",
            "error"
        )

        return redirect(
            url_for("customer_dashboard")
        )

    # =====================================================
    # CLOSE DATABASE
    # =====================================================

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()


# =========================================================
# CUSTOMER - SUBMIT SERVICE REVIEW
# =========================================================

@app.route(
    "/customer/submit-service-review",
    methods=["POST"]
)
def submit_service_review():

    # -----------------------------------------------------
    # LOGIN CHECK
    # -----------------------------------------------------

    if "user_id" not in session:

        flash(
            "Please login to submit a review.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    # -----------------------------------------------------
    # CUSTOMER ROLE CHECK
    # -----------------------------------------------------

    if session.get(
        "role",
        ""
    ).strip().lower() != "customer":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    customer_id = get_customer_id_from_user_id(session.get("user_id"))

    connection = None
    cursor = None

    try:

        # =================================================
        # GET FORM DATA
        # =================================================

        repair_request_id = request.form.get(
            "repair_request_id",
            ""
        ).strip()

        rating = request.form.get(
            "rating",
            ""
        ).strip()

        review_text = request.form.get(
            "review_text",
            ""
        ).strip()

        # =================================================
        # VALIDATE REPAIR REQUEST ID
        # =================================================

        if not repair_request_id:

            flash(
                "Invalid repair request.",
                "error"
            )

            return redirect(
                url_for("service_reviews")
            )

        try:

            repair_request_id = int(
                repair_request_id
            )

        except ValueError:

            flash(
                "Invalid repair request ID.",
                "error"
            )

            return redirect(
                url_for("service_reviews")
            )

        # =================================================
        # VALIDATE RATING
        # =================================================

        try:

            rating = int(rating)

        except ValueError:

            flash(
                "Please select a valid rating.",
                "error"
            )

            return redirect(
                url_for("service_reviews")
            )

        if rating < 1 or rating > 5:

            flash(
                "Rating must be between 1 and 5.",
                "error"
            )

            return redirect(
                url_for("service_reviews")
            )

        # =================================================
        # VALIDATE REVIEW TEXT
        # =================================================

        if len(review_text) > 1000:

            flash(
                "Review cannot be more than 1000 characters.",
                "error"
            )

            return redirect(
                url_for("service_reviews")
            )

        # =================================================
        # DATABASE CONNECTION
        # =================================================

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        # =================================================
        # GET REPAIR + TECHNICIAN INFORMATION
        #
        # IMPORTANT:
        #
        # We get technician_id from repair_requests.
        #
        # technician_id refers to technicians.id.
        # =================================================

        cursor.execute(
            """
            SELECT
                rr.id,
                rr.customer_id,
                rr.technician_id,
                rr.service_name,
                rr.status

            FROM repair_requests rr

            WHERE rr.id = %s

              AND rr.customer_id = %s

            LIMIT 1
            """,
            (
                repair_request_id,
                customer_id
            )
        )

        repair = cursor.fetchone()

        # =================================================
        # REPAIR NOT FOUND
        # =================================================

        if not repair:

            flash(
                "Repair request not found.",
                "error"
            )

            return redirect(
                url_for("service_reviews")
            )

        # =================================================
        # ONLY COMPLETED REPAIR CAN BE REVIEWED
        # =================================================

        if str(
            repair["status"]
        ).strip().lower() != "completed":

            flash(
                "You can review only completed repairs.",
                "error"
            )

            return redirect(
                url_for("service_reviews")
            )

        # =================================================
        # TECHNICIAN CHECK
        # =================================================

        technician_id = repair["technician_id"]

        if not technician_id:

            flash(
                "Technician information was not found for this repair.",
                "error"
            )

            return redirect(
                url_for("service_reviews")
            )

        # =================================================
        # GET TECHNICIAN USER ID
        #
        # notifications.user_id stores users.id.
        #
        # technicians.id is NOT the same as users.id.
        # =================================================

        cursor.execute(
            """
            SELECT
                id,
                user_id

            FROM technicians

            WHERE id = %s

            LIMIT 1
            """,
            (
                technician_id,
            )
        )

        technician = cursor.fetchone()

        if not technician:

            flash(
                "Technician profile was not found.",
                "error"
            )

            return redirect(
                url_for("service_reviews")
            )

        technician_user_id = technician["user_id"]

        # =================================================
        # CHECK EXISTING REVIEW
        # =================================================

        cursor.execute(
            """
            SELECT
                id

            FROM service_reviews

            WHERE repair_request_id = %s

              AND customer_id = %s

            LIMIT 1
            """,
            (
                repair_request_id,
                customer_id
            )
        )

        existing_review = cursor.fetchone()

        # =================================================
        # REVIEW ALREADY EXISTS
        # =================================================

        if existing_review:

            flash(
                "You have already submitted a review for this repair.",
                "error"
            )

            return redirect(
                url_for("service_reviews")
            )

        # =================================================
        # INSERT CUSTOMER REVIEW
        # =================================================

        cursor.execute(
            """
            INSERT INTO service_reviews
            (
                repair_request_id,
                customer_id,
                rating,
                review_text
            )

            VALUES
            (
                %s,
                %s,
                %s,
                %s
            )
            """,
            (
                repair_request_id,
                customer_id,
                rating,
                review_text
            )
        )

        # =================================================
        # CREATE TECHNICIAN NOTIFICATION
        #
        # Customer has now submitted a review.
        # Technician should receive notification.
        # =================================================

        cursor.execute(
            """
            INSERT INTO notifications
            (
                user_id,
                request_id,
                title,
                message,
                is_read,
                created_at
            )

            VALUES
            (
                %s,
                %s,
                %s,
                %s,
                0,
                NOW()
            )
            """,
            (
                technician_user_id,
                repair_request_id,
                "Customer Review Received",
                "A customer has submitted a review for your completed repair service."
            )
        )

        # =================================================
        # COMMIT BOTH OPERATIONS
        # =================================================

        connection.commit()

        print("\n====================================")
        print("CUSTOMER REVIEW SUBMITTED")
        print("CUSTOMER USER ID      :", customer_id)
        print("REPAIR REQUEST ID     :", repair_request_id)
        print("TECHNICIAN ID         :", technician_id)
        print("TECHNICIAN USER ID    :", technician_user_id)
        print("RATING                :", rating)
        print("TECHNICIAN NOTIFIED   : YES")
        print("====================================")

        # =================================================
        # SUCCESS MESSAGE
        # =================================================

        flash(
            "Your service review has been submitted successfully!",
            "success"
        )

        return redirect(
            url_for("service_reviews")
        )

    # =====================================================
    # MYSQL ERROR
    # =====================================================

    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("SUBMIT SERVICE REVIEW MYSQL ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to submit your review.",
            "error"
        )

        return redirect(
            url_for("service_reviews")
        )

    # =====================================================
    # GENERAL ERROR
    # =====================================================

    except Exception as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("SUBMIT SERVICE REVIEW ERROR")
        print(error)
        print("====================================")

        flash(
            "Something went wrong while submitting your review.",
            "error"
        )

        return redirect(
            url_for("service_reviews")
        )

    # =====================================================
    # CLOSE DATABASE
    # =====================================================

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()

@app.route("/customer/service-reviews/completed")
def completed_service_repairs():

    # -----------------------------------------------------
    # LOGIN CHECK
    # -----------------------------------------------------

    if "user_id" not in session:

        flash(
            "Please login to view your completed repairs.",
            "error"
        )

        return redirect(url_for("login"))


    # -----------------------------------------------------
    # CUSTOMER ROLE CHECK
    # -----------------------------------------------------

    if session.get("role", "").strip().lower() != "customer":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(url_for("login"))


    customer_id = get_customer_id_from_user_id(session.get("user_id"))

    connection = None
    cursor = None

    try:

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )


        cursor.execute(
            """
            SELECT
                rr.id AS repair_request_id,
                rr.service_name,
                rr.problem_description,
                rr.status,
                rr.requested_at,

                d.device_type,
                d.brand,
                d.model,
                d.serial_number

            FROM repair_requests rr

            LEFT JOIN devices d
                ON rr.device_id = d.id

            WHERE rr.customer_id = %s
            AND rr.status = 'Completed'

            ORDER BY rr.requested_at DESC
            """,
            (customer_id,)
        )

        completed_repairs = cursor.fetchall()


        return render_template(
            "completed_service_repairs.html",

            completed_repairs=completed_repairs,

            full_name=session.get(
                "full_name",
                "Customer"
            )
        )


    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("COMPLETED REPAIRS MYSQL ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to load completed repairs.",
            "error"
        )

        return redirect(
            url_for("service_reviews")
        )


    except Exception as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("COMPLETED REPAIRS ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to load completed repairs.",
            "error"
        )

        return redirect(
            url_for("service_reviews")
        )


    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()

@app.route("/customer/service-reviews/given")
def reviews_given():

    # =====================================================
    # LOGIN CHECK
    # =====================================================

    if "user_id" not in session:
        flash("Please login to view your reviews.", "error")
        return redirect(url_for("login"))

    # =====================================================
    # CUSTOMER ROLE CHECK
    # =====================================================

    if session.get("role", "").strip().lower() != "customer":
        session.clear()
        flash("Unauthorized access.", "error")
        return redirect(url_for("login"))

    customer_id = get_customer_id_from_user_id(session.get("user_id"))

    connection = None
    cursor = None

    try:

        # =================================================
        # DATABASE CONNECTION
        # =================================================

        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        # =================================================
        # GET CUSTOMER REVIEWS
        # =================================================

        cursor.execute(
            """
            SELECT
                sr.id AS review_id,
                sr.repair_request_id,
                sr.rating,
                sr.review_text,
                sr.created_at AS review_created_at,

                rr.service_name,
                rr.problem_description,
                rr.status,
                rr.requested_at,

                d.device_type,
                d.brand,
                d.model,
                d.serial_number

            FROM service_reviews sr

            INNER JOIN repair_requests rr
                ON sr.repair_request_id = rr.id

            LEFT JOIN devices d
                ON rr.device_id = d.id

            WHERE sr.customer_id = %s

            ORDER BY sr.created_at DESC
            """,
            (customer_id,)
        )

        reviews = cursor.fetchall()

        # =================================================
        # REVIEW COUNT
        # =================================================

        total_reviews = len(reviews)

        # =================================================
        # AVERAGE RATING
        # =================================================

        if total_reviews > 0:

            total_rating = sum(
                int(review["rating"])
                for review in reviews
                if review["rating"] is not None
            )

            rated_reviews = sum(
                1
                for review in reviews
                if review["rating"] is not None
            )

            if rated_reviews > 0:
                average_rating = round(
                    total_rating / rated_reviews,
                    1
                )
            else:
                average_rating = 0

        else:

            average_rating = 0

        # =================================================
        # RATING DISPLAY
        # =================================================

        if average_rating > 0:
            average_rating_display = f"{average_rating:.1f}"
        else:
            average_rating_display = "0.0"

        # =================================================
        # OPEN REVIEWS GIVEN PAGE
        # =================================================

        return render_template(
            "reviews_given.html",

            reviews=reviews,

            total_reviews=total_reviews,

            average_rating=average_rating,

            average_rating_display=average_rating_display,

            full_name=session.get(
                "full_name",
                "Customer"
            )
        )

    # =====================================================
    # MYSQL ERROR
    # =====================================================

    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("REVIEWS GIVEN MYSQL ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to load your reviews.",
            "error"
        )

        return redirect(
            url_for("service_reviews")
        )

    # =====================================================
    # GENERAL ERROR
    # =====================================================

    except Exception as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("REVIEWS GIVEN ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to load your reviews.",
            "error"
        )

        return redirect(
            url_for("service_reviews")
        )

    # =====================================================
    # CLOSE DATABASE
    # =====================================================

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()


@app.route("/customer/service-reviews/pending")
def pending_service_reviews():

    # -----------------------------------------------------
    # LOGIN CHECK
    # -----------------------------------------------------

    if "user_id" not in session:

        flash(
            "Please login to view pending reviews.",
            "error"
        )

        return redirect(url_for("login"))


    # -----------------------------------------------------
    # CUSTOMER ROLE CHECK
    # -----------------------------------------------------

    if session.get("role", "").strip().lower() != "customer":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(url_for("login"))


    customer_id = get_customer_id_from_user_id(session.get("user_id"))

    connection = None
    cursor = None

    try:

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )


        cursor.execute(
            """
            SELECT

                rr.id AS repair_request_id,
                rr.service_name,
                rr.problem_description,
                rr.status,
                rr.requested_at,

                d.device_type,
                d.brand,
                d.model,
                d.serial_number

            FROM repair_requests rr

            LEFT JOIN service_reviews sr
                ON rr.id = sr.repair_request_id
                AND sr.customer_id = %s

            LEFT JOIN devices d
                ON rr.device_id = d.id

            WHERE rr.customer_id = %s

            AND rr.status = 'Completed'

            AND sr.id IS NULL

            ORDER BY rr.requested_at DESC
            """,
            (
                customer_id,
                customer_id
            )
        )

        pending_reviews = cursor.fetchall()


        return render_template(
            "pending_service_reviews.html",

            pending_reviews=pending_reviews,

            full_name=session.get(
                "full_name",
                "Customer"
            )
        )


    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("PENDING REVIEWS MYSQL ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to load pending reviews.",
            "error"
        )

        return redirect(
            url_for("service_reviews")
        )


    except Exception as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("PENDING REVIEWS ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to load pending reviews.",
            "error"
        )

        return redirect(
            url_for("service_reviews")
        )


    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()

@app.route("/customer/service-reviews/feedback")
def customer_feedback():

    # -----------------------------------------------------
    # LOGIN CHECK
    # -----------------------------------------------------

    if "user_id" not in session:

        flash(
            "Please login to view your feedback.",
            "error"
        )

        return redirect(url_for("login"))


    # -----------------------------------------------------
    # CUSTOMER ROLE CHECK
    # -----------------------------------------------------

    if session.get("role", "").strip().lower() != "customer":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(url_for("login"))


    customer_id = get_customer_id_from_user_id(session.get("user_id"))

    connection = None
    cursor = None

    try:

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )


        cursor.execute(
            """
            SELECT

                sr.id AS review_id,
                sr.rating,
                sr.review_text,
                sr.created_at AS review_created_at,
                sr.updated_at AS review_updated_at,

                rr.id AS repair_request_id,
                rr.service_name,
                rr.problem_description,
                rr.status,
                rr.requested_at,

                d.device_type,
                d.brand,
                d.model,
                d.serial_number

            FROM service_reviews sr

            INNER JOIN repair_requests rr
                ON sr.repair_request_id = rr.id

            LEFT JOIN devices d
                ON rr.device_id = d.id

            WHERE sr.customer_id = %s

            ORDER BY sr.created_at DESC
            """,
            (customer_id,)
        )

        feedback = cursor.fetchall()


        total_reviews = len(feedback)


        average_rating = 0

        if feedback:

            average_rating = round(
                sum(
                    review["rating"]
                    for review in feedback
                ) / total_reviews,
                1
            )


        return render_template(
            "customer_feedback.html",

            feedback=feedback,

            total_reviews=total_reviews,

            average_rating=average_rating,

            full_name=session.get(
                "full_name",
                "Customer"
            )
        )


    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("CUSTOMER FEEDBACK MYSQL ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to load your feedback.",
            "error"
        )

        return redirect(
            url_for("service_reviews")
        )


    except Exception as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("CUSTOMER FEEDBACK ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to load your feedback.",
            "error"
        )

        return redirect(
            url_for("service_reviews")
        )


    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()


@app.route("/customer/service-reviews/<int:repair_request_id>")
def service_review_details(repair_request_id):

    # -----------------------------------------------------
    # LOGIN CHECK
    # -----------------------------------------------------

    if "user_id" not in session:

        flash(
            "Please login to view this repair review.",
            "error"
        )

        return redirect(
            url_for("login")
        )


    # -----------------------------------------------------
    # CUSTOMER ROLE CHECK
    # -----------------------------------------------------

    if session.get("role", "").strip().lower() != "customer":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(
            url_for("login")
        )


    customer_id = get_customer_id_from_user_id(session.get("user_id"))

    connection = None
    cursor = None


    try:

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )


        # -------------------------------------------------
        # GET COMPLETED REPAIR
        # -------------------------------------------------

        cursor.execute(
            """
            SELECT
                rr.id AS repair_request_id,
                rr.service_name,
                rr.problem_description,
                rr.status,
                rr.requested_at,

                d.device_type,
                d.brand,
                d.model,
                d.serial_number

            FROM repair_requests rr

            LEFT JOIN devices d
                ON rr.device_id = d.id

            WHERE rr.id = %s
            AND rr.customer_id = %s
            AND rr.status = 'Completed'
            """,
            (
                repair_request_id,
                customer_id
            )
        )

        repair = cursor.fetchone()


        # -------------------------------------------------
        # REPAIR NOT FOUND
        # -------------------------------------------------

        if not repair:

            flash(
                "Completed repair not found.",
                "error"
            )

            return redirect(
                url_for("service_reviews")
            )


        # -------------------------------------------------
        # GET EXISTING REVIEW
        # -------------------------------------------------

        cursor.execute(
            """
            SELECT
                id AS review_id,
                rating,
                review_text,
                created_at AS review_created_at

            FROM service_reviews

            WHERE customer_id = %s
            AND repair_request_id = %s
            """,
            (
                customer_id,
                repair_request_id
            )
        )

        review = cursor.fetchone()


        # -------------------------------------------------
        # OPEN REVIEW DETAILS
        # -------------------------------------------------

        return render_template(
            "service_review_details.html",

            repair=repair,

            review=review,

            full_name=session.get(
                "full_name",
                "Customer"
            )
        )


    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("SERVICE REVIEW DETAILS MYSQL ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to load review details.",
            "error"
        )

        return redirect(
            url_for("service_reviews")
        )


    except Exception as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("SERVICE REVIEW DETAILS ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to load review details.",
            "error"
        )

        return redirect(
            url_for("service_reviews")
        )


    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()




# =========================================================
# CUSTOMER - MY PROFILE
# =========================================================

@app.route("/customer/profile", methods=["GET", "POST"])
def customer_profile():

    # -----------------------------------------------------
    # LOGIN CHECK
    # -----------------------------------------------------

    if "user_id" not in session:

        flash(
            "Please login to view your profile.",
            "error"
        )

        return redirect(
            url_for("login")
        )


    # -----------------------------------------------------
    # CUSTOMER ROLE CHECK
    # -----------------------------------------------------

    if session.get(
        "role",
        ""
    ).strip().lower() != "customer":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(
            url_for("login")
        )


    user_id = session.get(
        "user_id"
    )

    connection = None
    cursor = None


    try:

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )


        # =================================================
        # UPDATE PROFILE
        # =================================================

        if request.method == "POST":

            full_name = request.form.get(
                "full_name",
                ""
            ).strip()

            email = request.form.get(
                "email",
                ""
            ).strip().lower()

            phone = request.form.get(
                "phone",
                ""
            ).strip()

            city = request.form.get(
                "city",
                ""
            ).strip()

            pincode = request.form.get(
                "pincode",
                ""
            ).strip()

            address = request.form.get(
                "address",
                ""
            ).strip()


            # -------------------------------------------------
            # VALIDATION
            # -------------------------------------------------

            if not full_name:

                flash(
                    "Full name is required.",
                    "error"
                )

                return redirect(
                    url_for("customer_profile")
                )


            if not email:

                flash(
                    "Email address is required.",
                    "error"
                )

                return redirect(
                    url_for("customer_profile")
                )


            if not phone:

                flash(
                    "Phone number is required.",
                    "error"
                )

                return redirect(
                    url_for("customer_profile")
                )


            # -------------------------------------------------
            # CHECK DUPLICATE EMAIL
            # -------------------------------------------------

            cursor.execute(
                """
                SELECT id
                FROM users
                WHERE LOWER(TRIM(email)) = %s
                AND id != %s
                LIMIT 1
                """,
                (
                    email,
                    user_id
                )
            )


            existing_email = cursor.fetchone()


            if existing_email:

                flash(
                    "This email address is already being used by another account.",
                    "error"
                )

                return redirect(
                    url_for("customer_profile")
                )


            # -------------------------------------------------
            # UPDATE USERS TABLE
            # -------------------------------------------------

            cursor.execute(
                """
                UPDATE users
                SET
                    full_name = %s,
                    email = %s,
                    phone = %s
                WHERE id = %s
                AND LOWER(TRIM(role)) = 'customer'
                LIMIT 1
                """,
                (
                    full_name,
                    email,
                    phone,
                    user_id
                )
            )


            # -------------------------------------------------
            # CHECK CUSTOMER RECORD
            # -------------------------------------------------

            cursor.execute(
                """
                SELECT user_id
                FROM customers
                WHERE user_id = %s
                LIMIT 1
                """,
                (
                    user_id,
                )
            )


            customer_exists = cursor.fetchone()


            # -------------------------------------------------
            # UPDATE CUSTOMER
            # -------------------------------------------------

            if customer_exists:

                cursor.execute(
                    """
                    UPDATE customers
                    SET
                        city = %s,
                        pincode = %s,
                        address = %s
                    WHERE user_id = %s
                    LIMIT 1
                    """,
                    (
                        city,
                        pincode,
                        address,
                        user_id
                    )
                )


            # -------------------------------------------------
            # CREATE CUSTOMER RECORD IF NOT EXISTS
            # -------------------------------------------------

            else:

                cursor.execute(
                    """
                    INSERT INTO customers
                    (
                        user_id,
                        city,
                        pincode,
                        address
                    )
                    VALUES
                    (
                        %s,
                        %s,
                        %s,
                        %s
                    )
                    """,
                    (
                        user_id,
                        city,
                        pincode,
                        address
                    )
                )


            # -------------------------------------------------
            # SAVE CHANGES
            # -------------------------------------------------

            connection.commit()


            # -------------------------------------------------
            # UPDATE LOGIN SESSION
            # -------------------------------------------------

            session["full_name"] = full_name
            session["email"] = email


            flash(
                "Your profile has been updated successfully.",
                "success"
            )


            return redirect(
                url_for("customer_profile")
            )


        # =================================================
        # LOAD PROFILE
        # =================================================

        cursor.execute(
            """
            SELECT
                u.id,
                u.full_name,
                u.email,
                u.phone,
                u.role,
                c.city,
                c.pincode,
                c.address
            FROM users u
            LEFT JOIN customers c
                ON u.id = c.user_id
            WHERE u.id = %s
            AND LOWER(TRIM(u.role)) = 'customer'
            LIMIT 1
            """,
            (
                user_id,
            )
        )


        profile = cursor.fetchone()


        # -------------------------------------------------
        # PROFILE NOT FOUND
        # -------------------------------------------------

        if not profile:

            flash(
                "Customer profile could not be found.",
                "error"
            )

            return redirect(
                url_for("customer_dashboard")
            )


        # =================================================
        # OPEN MY PROFILE PAGE
        #
        # File name:
        # templates/my_profile.html
        #
        # HTML variable:
        # customer
        # =================================================

        return render_template(
            "my_profile.html",
            customer=profile
        )


    # =====================================================
    # MYSQL ERROR
    # =====================================================

    except mysql.connector.Error as error:

        if connection:

            connection.rollback()


        print(
            "\n===================================="
        )

        print(
            "CUSTOMER PROFILE MYSQL ERROR:"
        )

        print(
            error
        )

        print(
            "====================================\n"
        )


        flash(
            "Unable to load or update your profile.",
            "error"
        )


        return redirect(
            url_for("customer_dashboard")
        )


    # =====================================================
    # GENERAL ERROR
    # =====================================================

    except Exception as error:

        if connection:

            connection.rollback()


        print(
            "\n===================================="
        )

        print(
            "CUSTOMER PROFILE ERROR:"
        )

        print(
            error
        )

        print(
            "====================================\n"
        )


        flash(
            "Something went wrong while loading your profile.",
            "error"
        )


        return redirect(
            url_for("customer_dashboard")
        )


    # =====================================================
    # CLOSE DATABASE
    # =====================================================

    finally:

        if cursor:

            cursor.close()


        if connection:

            connection.close()


# =========================================================
# PROFILE ALIAS
# =========================================================

@app.route("/profile")
def profile():

    return redirect(
        url_for("customer_profile")
    )





# =========================================================
# CUSTOMER - MY DEVICES
# =========================================================

@app.route("/customer/devices", methods=["GET"])
def my_devices():

    # -----------------------------------------------------
    # LOGIN CHECK
    # -----------------------------------------------------

    if "user_id" not in session:

        flash(
            "Please login to view your devices.",
            "error"
        )

        return redirect(
            url_for("login")
        )


    # -----------------------------------------------------
    # CUSTOMER ROLE CHECK
    # -----------------------------------------------------

    if session.get("role", "").strip().lower() != "customer":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(
            url_for("login")
        )


    customer_id = get_customer_id_from_user_id(session.get("user_id"))

    if not customer_id:

        flash(
            "Customer account information could not be found.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    connection = None
    cursor = None


    try:

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )


        # -------------------------------------------------
        # GET CUSTOMER DEVICES
        # -------------------------------------------------

        cursor.execute(
            """
            SELECT
                id,
                customer_id,
                device_type,
                brand,
                model,
                serial_number,
                purchase_date,
                problem_description
            FROM devices
            WHERE customer_id = %s
            ORDER BY id DESC
            """,
            (
                customer_id,
            )
        )


        devices = cursor.fetchall()


        print("\n====================================")
        print("MY DEVICES")
        print("CUSTOMER ID :", customer_id)
        print("DEVICE COUNT:", len(devices))
        print("====================================")


        return render_template(
            "my_devices.html",
            devices=devices,
            full_name=session.get("full_name"),
            email=session.get("email")
        )


    except mysql.connector.Error as error:

        print("\n====================================")
        print("MY DEVICES MYSQL ERROR")
        print(error)
        print("====================================")


        flash(
            "Unable to load your devices. Please try again.",
            "error"
        )


        return redirect(
            url_for("customer_dashboard")
        )


    except Exception as error:

        print("\n====================================")
        print("MY DEVICES ERROR")
        print(error)
        print("====================================")


        flash(
            "Something went wrong while loading your devices.",
            "error"
        )


        return redirect(
            url_for("customer_dashboard")
        )


    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()


# =========================================================
# CUSTOMER - ADD DEVICE
# =========================================================

@app.route(
    "/customer/devices/add",
    methods=["POST"]
)
def add_device():

    if "user_id" not in session:

        return redirect(
            url_for("login")
        )


    if session.get("role") != "customer":

        session.clear()

        return redirect(
            url_for("login")
        )


    customer_id = get_customer_id_from_user_id(session.get("user_id"))


    device_type = request.form.get(
        "device_type",
        ""
    ).strip()

    brand = request.form.get(
        "brand",
        ""
    ).strip()

    model = request.form.get(
        "model",
        ""
    ).strip()

    serial_number = request.form.get(
        "serial_number",
        ""
    ).strip()

    problem_description = request.form.get(
        "problem_description",
        ""
    ).strip()

    purchase_date = request.form.get(
        "purchase_date",
        ""
    ).strip()


    if not device_type:

        flash(
            "Please select the device type.",
            "error"
        )

        return redirect(
            url_for("my_devices")
        )


    if not brand:

        flash(
            "Please enter the device brand.",
            "error"
        )

        return redirect(
            url_for("my_devices")
        )


    connection = None
    cursor = None


    try:

        connection = get_db_connection()

        cursor = connection.cursor()


        cursor.execute(
            """
            INSERT INTO devices
            (
                customer_id,
                device_type,
                brand,
                model,
                serial_number,
                problem_description,
                purchase_date
            )
            VALUES
            (
                %s,
                %s,
                %s,
                %s,
                %s,
                %s,
                %s
            )
            """,
            (
                customer_id,
                device_type,
                brand,
                model,
                serial_number,
                problem_description,
                purchase_date if purchase_date else None
            )
        )


        connection.commit()


        flash(
            "Device added successfully.",
            "success"
        )


        return redirect(
            url_for("my_devices")
        )


    except mysql.connector.Error as error:

        if connection:
            connection.rollback()


        print("\n====================================")
        print("ADD DEVICE MYSQL ERROR")
        print(error)
        print("====================================")


        flash(
            "Unable to add the device.",
            "error"
        )


        return redirect(
            url_for("my_devices")
        )


    except Exception as error:

        if connection:
            connection.rollback()


        print("\n====================================")
        print("ADD DEVICE ERROR")
        print(error)
        print("====================================")


        flash(
            "Unable to add the device.",
            "error"
        )


        return redirect(
            url_for("my_devices")
        )


    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()


# =========================================================
# CUSTOMER - DELETE DEVICE
# =========================================================

@app.route(
    "/customer/devices/delete/<int:device_id>",
    methods=["POST"]
)
def delete_device(device_id):

    if "user_id" not in session:

        return redirect(
            url_for("login")
        )


    if session.get("role") != "customer":

        session.clear()

        return redirect(
            url_for("login")
        )


    customer_id = get_customer_id_from_user_id(session.get("user_id"))

    connection = None
    cursor = None


    try:

        connection = get_db_connection()

        cursor = connection.cursor()


        cursor.execute(
            """
            DELETE FROM devices
            WHERE id = %s
            AND customer_id = %s
            LIMIT 1
            """,
            (
                device_id,
                customer_id
            )
        )


        if cursor.rowcount == 0:

            connection.rollback()

            flash(
                "Device was not found or does not belong to your account.",
                "error"
            )

            return redirect(
                url_for("my_devices")
            )


        connection.commit()


        flash(
            "Device removed successfully.",
            "success"
        )


        return redirect(
            url_for("my_devices")
        )


    except mysql.connector.Error as error:

        if connection:
            connection.rollback()


        print("\n====================================")
        print("DELETE DEVICE MYSQL ERROR")
        print(error)
        print("====================================")


        flash(
            "Unable to remove the device.",
            "error"
        )


        return redirect(
            url_for("my_devices")
        )


    except Exception as error:

        if connection:
            connection.rollback()


        print("\n====================================")
        print("DELETE DEVICE ERROR")
        print(error)
        print("====================================")


        flash(
            "Unable to remove the device.",
            "error"
        )


        return redirect(
            url_for("my_devices")
        )


    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()


# =========================================================
# CUSTOMER - REPAIR SERVICES
# =========================================================

@app.route("/customer/repair-services", methods=["GET"])
def repair_services():

    # -----------------------------------------------------
    # LOGIN CHECK
    # -----------------------------------------------------

    if "user_id" not in session:

        flash(
            "Please login to view repair services.",
            "error"
        )

        return redirect(url_for("login"))

    # -----------------------------------------------------
    # CUSTOMER ROLE CHECK
    # -----------------------------------------------------

    if session.get("role", "").strip().lower() != "customer":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(url_for("login"))

    connection = None
    cursor = None

    try:

        # -------------------------------------------------
        # DATABASE CONNECTION
        # -------------------------------------------------

        connection = get_db_connection()

        cursor = connection.cursor(dictionary=True)

        # -------------------------------------------------
        # GET ACTIVE TECHNICIAN SERVICES
        # -------------------------------------------------
        #
        # technician_services
        #       |
        #       | technician_id
        #       v
        # technicians
        #       |
        #       | user_id
        #       v
        # users
        #
        # This gives every customer's page the correct
        # technician's own name, email and phone number.
        #
        # No customer ID is used here.
        # Therefore this works for every customer account.
        #
        # -------------------------------------------------

        cursor.execute(
            """
            SELECT
                ts.id AS service_id,
                ts.technician_id,

                ts.service_name,
                ts.category,
                ts.description,
                ts.service_charge,
                ts.estimated_time,
                ts.service_area,
                ts.availability,
                ts.status,

                t.id AS technician_table_id,

                u.id AS technician_user_id,
                u.full_name AS technician_name,
                u.email AS technician_email,
                u.phone AS technician_phone

            FROM technician_services ts

            INNER JOIN technicians t
                ON ts.technician_id = t.id

            INNER JOIN users u
                ON t.user_id = u.id

            WHERE LOWER(TRIM(ts.status)) = 'active'

            ORDER BY ts.id DESC
            """
        )

        technician_services = cursor.fetchall() or []

        # -------------------------------------------------
        # DEBUG
        # -------------------------------------------------

        print("\n====================================")
        print("CUSTOMER REPAIR SERVICES OPEN")
        print(
            "ACTIVE TECHNICIAN SERVICES :",
            len(technician_services)
        )
        print("====================================")

        for service in technician_services:

            print(
                "SERVICE :",
                service.get("service_name"),
                "| TECHNICIAN :",
                service.get("technician_name"),
                "| EMAIL :",
                service.get("technician_email"),
                "| PHONE :",
                service.get("technician_phone"),
                "| CATEGORY :",
                service.get("category"),
                "| CHARGE :",
                service.get("service_charge"),
                "| STATUS :",
                service.get("status")
            )

        # -------------------------------------------------
        # OPEN CUSTOMER REPAIR SERVICES PAGE
        # -------------------------------------------------

        return render_template(

            "repair_services.html",

            technician_services=technician_services,

            full_name=session.get(
                "full_name",
                "Customer"
            ),

            email=session.get(
                "email",
                ""
            )
        )

    # -----------------------------------------------------
    # MYSQL ERROR
    # -----------------------------------------------------

    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("CUSTOMER REPAIR SERVICES MYSQL ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to load repair services.",
            "error"
        )

        return redirect(
            url_for("customer_dashboard")
        )

    # -----------------------------------------------------
    # GENERAL ERROR
    # -----------------------------------------------------

    except Exception as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("CUSTOMER REPAIR SERVICES ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to load repair services.",
            "error"
        )

        return redirect(
            url_for("customer_dashboard")
        )

    # -----------------------------------------------------
    # CLOSE DATABASE
    # -----------------------------------------------------

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()
# =========================================================
# CREATE NOTIFICATION
# =========================================================

def create_notification(
    user_id,
    title,
    message,
    request_id=None,
    allow_duplicate=False
):

    connection = None
    cursor = None

    try:

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        # =====================================================
        # CHECK USER
        # =====================================================

        cursor.execute(
            """
            SELECT id, role
            FROM users
            WHERE id = %s
            LIMIT 1
            """,
            (
                user_id,
            )
        )

        user = cursor.fetchone()

        if not user:

            print("\n====================================")
            print("NOTIFICATION BLOCKED")
            print("USER NOT FOUND :", user_id)
            print("TITLE :", title)
            print("====================================")

            return False

        user_role = str(
            user["role"]
        ).strip().lower()

        # =====================================================
        # CUSTOMER NOTIFICATIONS
        #
        # Customer notifications MUST NOT use technician
        # notification preferences.
        #
        # The customer_id passed here must be the customer
        # who owns the repair request.
        # =====================================================

        if user_role == "customer":

            allowed_customer_titles = [
                "request submitted",
                "repair request accepted",
                "technician on the way",
                "technician arrived",
                "device received",
                "repair started",
                "repair completed",
                "review pending"
            ]

            if str(title).strip().lower() not in allowed_customer_titles:

                print("\n====================================")
                print("CUSTOMER NOTIFICATION BLOCKED")
                print("USER ID :", user_id)
                print("TITLE :", title)
                print("====================================")

                return False

        # =====================================================
        # TECHNICIAN NOTIFICATIONS
        # =====================================================

        elif user_role == "technician":

            # -------------------------------------------------
            # GET TECHNICIAN PREFERENCES
            # -------------------------------------------------

            cursor.execute(
                """
                SELECT
                    repair_request_notifications,
                    dashboard_notifications,
                    important_updates
                FROM technician_notification_preferences
                WHERE user_id = %s
                LIMIT 1
                """,
                (
                    user_id,
                )
            )

            preferences = cursor.fetchone()

            # -------------------------------------------------
            # DEFAULT TECHNICIAN PREFERENCES
            # -------------------------------------------------

            if preferences is None:

                cursor.execute(
                    """
                    INSERT INTO technician_notification_preferences
                    (
                        user_id,
                        repair_request_notifications,
                        dashboard_notifications,
                        email_notifications,
                        important_updates
                    )
                    VALUES
                    (
                        %s,
                        1,
                        1,
                        1,
                        1
                    )
                    """,
                    (
                        user_id,
                    )
                )

                connection.commit()

                preferences = {
                    "repair_request_notifications": 1,
                    "dashboard_notifications": 1,
                    "important_updates": 1
                }

            title_lower = str(
                title
            ).strip().lower()

            # -------------------------------------------------
            # NEW REPAIR REQUEST
            # -------------------------------------------------

            if title_lower == "new repair request":

                if not preferences[
                    "repair_request_notifications"
                ]:

                    return False

            # -------------------------------------------------
            # DASHBOARD NOTIFICATIONS
            # -------------------------------------------------

            elif title_lower in [
                "request submitted",
                "repair request accepted",
                "technician on the way",
                "technician arrived",
                "device received",
                "repair started",
                "repair completed",
                "review pending"
            ]:

                if not preferences[
                    "dashboard_notifications"
                ]:

                    return False

            # -------------------------------------------------
            # IMPORTANT UPDATES
            # -------------------------------------------------

            elif title_lower in [
                "important update",
                "important updates",
                "account update",
                "system update",
                "profile update",
                "profile updated"
            ]:

                if not preferences[
                    "important_updates"
                ]:

                    return False

        # =====================================================
        # UNKNOWN ROLE
        # =====================================================

        else:

            print("\n====================================")
            print("NOTIFICATION BLOCKED")
            print("UNKNOWN ROLE :", user_role)
            print("USER ID :", user_id)
            print("TITLE :", title)
            print("====================================")

            return False

        # =====================================================
        # DUPLICATE CHECK
        #
        # IMPORTANT:
        #
        # Duplicate is checked using:
        #
        # USER + REQUEST + TITLE
        #
        # Therefore:
        #
        # Customer 1 / Request 10 / Started
        #
        # is completely separate from:
        #
        # Customer 2 / Request 20 / Started
        # =====================================================

        if not allow_duplicate:

            if request_id is not None:

                cursor.execute(
                    """
                    SELECT id
                    FROM notifications
                    WHERE user_id = %s
                      AND request_id = %s
                      AND title = %s
                    LIMIT 1
                    """,
                    (
                        user_id,
                        request_id,
                        title
                    )
                )

            else:

                cursor.execute(
                    """
                    SELECT id
                    FROM notifications
                    WHERE user_id = %s
                      AND request_id IS NULL
                      AND title = %s
                    LIMIT 1
                    """,
                    (
                        user_id,
                        title
                    )
                )

            existing_notification = cursor.fetchone()

            if existing_notification:

                print("\n====================================")
                print("DUPLICATE NOTIFICATION BLOCKED")
                print("USER ID :", user_id)
                print("REQUEST ID :", request_id)
                print("TITLE :", title)
                print("====================================")

                return False

        # =====================================================
        # CREATE NOTIFICATION
        # =====================================================

        cursor.execute(
            """
            INSERT INTO notifications
            (
                user_id,
                request_id,
                title,
                message,
                is_read,
                created_at
            )
            VALUES
            (
                %s,
                %s,
                %s,
                %s,
                0,
                NOW()
            )
            """,
            (
                user_id,
                request_id,
                title,
                message
            )
        )

        connection.commit()

        print("\n====================================")
        print("NOTIFICATION CREATED SUCCESSFULLY")
        print("USER ID :", user_id)
        print("ROLE :", user_role)
        print("REQUEST ID :", request_id)
        print("TITLE :", title)
        print("====================================")

        return True

    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("NOTIFICATION MYSQL ERROR")
        print(error)
        print("====================================")

        return False

    except Exception as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("NOTIFICATION ERROR")
        print(error)
        print("====================================")

        return False

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()

# =========================================================
# ENSURE CUSTOMER REPAIR WORKFLOW NOTIFICATIONS
# =========================================================


# =========================================================
# CUSTOMER - ENSURE REPAIR WORKFLOW NOTIFICATIONS
# =========================================================

def ensure_customer_repair_notifications(
    customer_id,
    repair_id,
    repair_status
):

    # -----------------------------------------------------
    # BASIC VALIDATION
    # -----------------------------------------------------

    if not customer_id or not repair_id:

        print("\n====================================")
        print("CUSTOMER WORKFLOW NOTIFICATION SKIPPED")
        print("CUSTOMER ID :", customer_id)
        print("REPAIR ID   :", repair_id)
        print("STATUS      :", repair_status)
        print("====================================")

        return False

    try:

        # -------------------------------------------------
        # GET CUSTOMER USER ID
        # notifications.user_id MUST BE users.id
        # -------------------------------------------------

        customer_user_id = get_customer_user_id(
            customer_id
        )

        if not customer_user_id:

            print("\n====================================")
            print("CUSTOMER USER ID NOT FOUND")
            print("CUSTOMER ID :", customer_id)
            print("REPAIR ID   :", repair_id)
            print("====================================")

            return False

        # -------------------------------------------------
        # NORMALIZE STATUS
        # -------------------------------------------------

        status = str(
            repair_status or ""
        ).strip().lower()

        print("\n====================================")
        print("CUSTOMER WORKFLOW NOTIFICATION")
        print("CUSTOMER ID      :", customer_id)
        print("CUSTOMER USER ID :", customer_user_id)
        print("REPAIR ID        :", repair_id)
        print("STATUS           :", status)
        print("====================================")

        notification_created = False

        # =================================================
        # 1. ACCEPTED
        # =================================================
        #
        # Technician accepts request
        #
        # CREATE ONLY:
        # Repair Request Accepted
        #
        # =================================================

        if status == "accepted":

            result = create_notification(
                customer_user_id,
                "Repair Request Accepted",
                "Your repair request has been accepted by a technician.",
                repair_id
            )

            print(
                "ACCEPTED NOTIFICATION RESULT :",
                result
            )

            if result:
                notification_created = True

        # =================================================
        # 2. DEVICE RECEIVED
        # =================================================
        #
        # Drop-off device is received
        #
        # CREATE ONLY:
        # Device Received
        #
        # =================================================

        elif status == "device received":

            result = create_notification(
                customer_user_id,
                "Device Received",
                "Your device has been received by the technician. You can now track the repair progress.",
                repair_id
            )

            print(
                "DEVICE RECEIVED NOTIFICATION RESULT :",
                result
            )

            if result:
                notification_created = True

        # =================================================
        # 3. IN PROGRESS / REPAIR STARTED
        # =================================================
        #
        # Technician starts repair
        #
        # CREATE ONLY:
        # Repair Started
        #
        # IMPORTANT:
        # DO NOT CREATE ACCEPTED AGAIN.
        #
        # =================================================

        elif status == "in progress":

            result = create_notification(
                customer_user_id,
                "Repair Started",
                "Your repair request has been started by the technician.",
                repair_id
            )

            print(
                "REPAIR STARTED NOTIFICATION RESULT :",
                result
            )

            if result:
                notification_created = True

        # =================================================
        # 4. COMPLETED
        # =================================================
        #
        # Technician completes repair
        #
        # CREATE:
        # Repair Completed
        #
        # AND:
        # Review Pending
        #
        # =================================================

        elif status == "completed":

            # ---------------------------------------------
            # REPAIR COMPLETED
            # ---------------------------------------------

            completed_result = create_notification(
                customer_user_id,
                "Repair Completed",
                "Your repair request has been completed by the technician.",
                repair_id
            )

            print(
                "COMPLETED NOTIFICATION RESULT :",
                completed_result
            )

            if completed_result:
                notification_created = True

            # ---------------------------------------------
            # CHECK WHETHER REVIEW ALREADY EXISTS
            # ---------------------------------------------

            connection = None
            cursor = None
            existing_review = None

            try:

                connection = get_db_connection()

                cursor = connection.cursor(
                    dictionary=True
                )

                cursor.execute(
                    """
                    SELECT id
                    FROM service_reviews
                    WHERE repair_request_id = %s
                      AND customer_id = %s
                    LIMIT 1
                    """,
                    (
                        repair_id,
                        customer_id
                    )
                )

                existing_review = cursor.fetchone()

            except Exception as review_check_error:

                print(
                    "REVIEW CHECK ERROR :",
                    review_check_error
                )

            finally:

                if cursor:
                    cursor.close()

                if connection:
                    connection.close()

            # ---------------------------------------------
            # REVIEW PENDING
            # ---------------------------------------------

            if not existing_review:

                review_result = create_notification(
                    customer_user_id,
                    "Review Pending",
                    "Your repair has been completed. Please share your service review and rating for this repair.",
                    repair_id
                )

                print(
                    "REVIEW PENDING NOTIFICATION RESULT :",
                    review_result
                )

                if review_result:
                    notification_created = True

            else:

                print(
                    "REVIEW ALREADY EXISTS - "
                    "REVIEW PENDING NOTIFICATION NOT CREATED"
                )

        # =================================================
        # UNKNOWN STATUS
        # =================================================

        else:

            print(
                "NO CUSTOMER NOTIFICATION RULE FOR STATUS :",
                status
            )

            return False

        # =================================================
        # FINAL RESULT
        # =================================================

        print("\n====================================")
        print(
            "CUSTOMER WORKFLOW NOTIFICATION FINISHED"
        )
        print(
            "NOTIFICATION CREATED :",
            notification_created
        )
        print("====================================")

        return notification_created

    except Exception as error:

        print("\n====================================")
        print("CUSTOMER WORKFLOW NOTIFICATION ERROR")
        print(error)
        print("====================================")

        return False

# =========================================================
# CUSTOMER - CREATE REPAIR REQUEST
# =========================================================

@app.route("/customer/repair-request", methods=["GET", "POST"])
def create_repair_request():

    # =====================================================
    # LOGIN CHECK
    # =====================================================

    if "user_id" not in session:

        flash(
            "Please login to create a repair request.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    # =====================================================
    # CUSTOMER ROLE CHECK
    # =====================================================

    if session.get("role", "").strip().lower() != "customer":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    # =====================================================
    # USER ID
    # =====================================================

    user_id = session.get("user_id")

    connection = None
    cursor = None

    # =====================================================
    # GET CUSTOMER ID
    # =====================================================

    try:

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        cursor.execute(
            """
            SELECT id
            FROM customers
            WHERE user_id = %s
            LIMIT 1
            """,
            (
                user_id,
            )
        )

        customer = cursor.fetchone()

    except mysql.connector.Error as error:

        print("\n====================================")
        print("GET CUSTOMER ID MYSQL ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to load customer information.",
            "error"
        )

        return redirect(
            url_for("customer_dashboard")
        )

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()

    # =====================================================
    # CUSTOMER NOT FOUND
    # =====================================================

    if not customer:

        flash(
            "Customer profile not found.",
            "error"
        )

        return redirect(
            url_for("customer_dashboard")
        )

    customer_id = customer["id"]

    # =====================================================
    # GET SELECTED SERVICE VALUES
    # =====================================================

    service_id = request.args.get(
        "service_id",
        ""
    ).strip()

    technician_id = request.args.get(
        "technician_id",
        ""
    ).strip()

    service_name = request.args.get(
        "service_name",
        ""
    ).strip()

    # =====================================================
    # POST - GET FORM SERVICE VALUES
    # =====================================================

    if request.method == "POST":

        service_id = request.form.get(
            "service_id",
            service_id
        ).strip()

        technician_id = request.form.get(
            "technician_id",
            technician_id
        ).strip()

        service_name = request.form.get(
            "service_name",
            service_name
        ).strip()

    # =====================================================
    # GET CUSTOMER DEVICES
    # =====================================================

    connection = None
    cursor = None
    devices = []

    try:

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        cursor.execute(
            """
            SELECT
                id,
                customer_id,
                device_type,
                brand,
                model,
                serial_number,
                purchase_date,
                problem_description
            FROM devices
            WHERE customer_id = %s
            ORDER BY id DESC
            """,
            (
                customer_id,
            )
        )

        devices = cursor.fetchall() or []

    except mysql.connector.Error as error:

        print("\n====================================")
        print("CUSTOMER DEVICES MYSQL ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to load your devices.",
            "error"
        )

        return redirect(
            url_for("my_devices")
        )

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()

    # =====================================================
    # NO DEVICE
    # =====================================================

    if not devices:

        flash(
            "Please add a device before creating a repair request.",
            "error"
        )

        return redirect(
            url_for("my_devices")
        )

    # =====================================================
    # SELECTED TECHNICIAN DATA
    # =====================================================

    technician_name = ""
    technician_email = ""
    technician_phone = ""

    # =====================================================
    # VALIDATE SERVICE + TECHNICIAN
    # =====================================================

    if request.method == "GET":

        if not service_id or not technician_id:

            flash(
                "Please select a valid technician service.",
                "error"
            )

            return redirect(
                url_for("repair_services")
            )

    if service_id and technician_id:

        connection = None
        cursor = None
        selected_service = None

        try:

            connection = get_db_connection()

            cursor = connection.cursor(
                dictionary=True
            )

            cursor.execute(
                """
                SELECT
                    ts.id AS service_id,
                    ts.technician_id,
                    ts.service_name,
                    ts.status,

                    t.user_id AS technician_user_id,

                    u.full_name AS technician_name,
                    u.email AS technician_email,
                    u.phone AS technician_phone

                FROM technician_services ts

                INNER JOIN technicians t
                    ON ts.technician_id = t.id

                INNER JOIN users u
                    ON t.user_id = u.id

                WHERE ts.id = %s
                  AND ts.technician_id = %s
                  AND LOWER(TRIM(ts.status)) = 'active'

                LIMIT 1
                """,
                (
                    service_id,
                    technician_id
                )
            )

            selected_service = cursor.fetchone()

        except mysql.connector.Error as error:

            print("\n====================================")
            print("SELECTED SERVICE MYSQL ERROR")
            print(error)
            print("====================================")

            flash(
                "Unable to load the selected repair service.",
                "error"
            )

            return redirect(
                url_for("repair_services")
            )

        finally:

            if cursor:
                cursor.close()

            if connection:
                connection.close()

        # =================================================
        # SERVICE NOT FOUND
        # =================================================

        if not selected_service:

            flash(
                "The selected repair service is no longer available.",
                "error"
            )

            return redirect(
                url_for("repair_services")
            )

        # =================================================
        # SAVE SELECTED SERVICE DATA
        # =================================================

        service_id = str(
            selected_service["service_id"]
        )

        technician_id = str(
            selected_service["technician_id"]
        )

        service_name = selected_service[
            "service_name"
        ]

        technician_name = (
            selected_service["technician_name"]
            or "Technician"
        )

        technician_email = (
            selected_service["technician_email"]
            or ""
        )

        technician_phone = (
            selected_service["technician_phone"]
            or ""
        )

    # =====================================================
    # POST - CREATE REPAIR REQUEST
    # =====================================================

    if request.method == "POST":

        # -------------------------------------------------
        # FORM VALUES
        # -------------------------------------------------

        device_id = request.form.get(
            "device_id",
            ""
        ).strip()

        problem_description = request.form.get(
            "problem_description",
            ""
        ).strip()

        preferred_date = request.form.get(
            "preferred_date",
            ""
        ).strip()

        preferred_time = request.form.get(
            "preferred_time",
            ""
        ).strip()

        service_address = request.form.get(
            "service_address",
            ""
        ).strip()

        city = request.form.get(
            "city",
            ""
        ).strip()

        pincode = request.form.get(
            "pincode",
            ""
        ).strip()

        # =================================================
        # SERVICE TYPE
        # ONLY TWO OPTIONS
        # =================================================

        service_type = request.form.get(
            "service_type",
            ""
        ).strip()

        if service_type not in (
            "Home Visit",
            "Drop-off"
        ):

            flash(
                "Please select Home Visit or Drop-off.",
                "error"
            )

            return redirect(
                url_for(
                    "create_repair_request",
                    service_id=service_id,
                    technician_id=technician_id,
                    service_name=service_name
                )
            )

        # =================================================
        # BASIC VALIDATION
        # =================================================

        if not service_id or not technician_id:

            flash(
                "Please select a valid technician service.",
                "error"
            )

            return redirect(
                url_for("repair_services")
            )

        if not device_id:

            flash(
                "Please select your device.",
                "error"
            )

            return redirect(
                url_for(
                    "create_repair_request",
                    service_id=service_id,
                    technician_id=technician_id,
                    service_name=service_name
                )
            )

        if not problem_description:

            flash(
                "Please describe the problem with your device.",
                "error"
            )

            return redirect(
                url_for(
                    "create_repair_request",
                    service_id=service_id,
                    technician_id=technician_id,
                    service_name=service_name
                )
            )

        if not preferred_date:

            flash(
                "Please select your preferred date.",
                "error"
            )

            return redirect(
                url_for(
                    "create_repair_request",
                    service_id=service_id,
                    technician_id=technician_id,
                    service_name=service_name
                )
            )

        if not preferred_time:

            flash(
                "Please select your preferred time.",
                "error"
            )

            return redirect(
                url_for(
                    "create_repair_request",
                    service_id=service_id,
                    technician_id=technician_id,
                    service_name=service_name
                )
            )

        if not service_address:

            flash(
                "Please enter your service address.",
                "error"
            )

            return redirect(
                url_for(
                    "create_repair_request",
                    service_id=service_id,
                    technician_id=technician_id,
                    service_name=service_name
                )
            )

        # =================================================
        # DATABASE INSERT
        # =================================================

        connection = None
        cursor = None

        try:

            connection = get_db_connection()

            cursor = connection.cursor(
                dictionary=True
            )

            # ---------------------------------------------
            # VERIFY DEVICE BELONGS TO CUSTOMER
            # ---------------------------------------------

            cursor.execute(
                """
                SELECT
                    id
                FROM devices
                WHERE id = %s
                  AND customer_id = %s
                LIMIT 1
                """,
                (
                    device_id,
                    customer_id
                )
            )

            selected_device = cursor.fetchone()

            if not selected_device:

                flash(
                    "Invalid device selected.",
                    "error"
                )

                return redirect(
                    url_for(
                        "create_repair_request",
                        service_id=service_id,
                        technician_id=technician_id,
                        service_name=service_name
                    )
                )

            # ---------------------------------------------
            # VERIFY SERVICE + TECHNICIAN
            # ---------------------------------------------

            cursor.execute(
                """
                SELECT
                    ts.id AS service_id,
                    ts.technician_id,
                    ts.service_name,
                    ts.status,

                    t.user_id AS technician_user_id,

                    u.full_name AS technician_name,
                    u.email AS technician_email,
                    u.phone AS technician_phone

                FROM technician_services ts

                INNER JOIN technicians t
                    ON ts.technician_id = t.id

                INNER JOIN users u
                    ON t.user_id = u.id

                WHERE ts.id = %s
                  AND ts.technician_id = %s
                  AND LOWER(TRIM(ts.status)) = 'active'

                LIMIT 1
                """,
                (
                    service_id,
                    technician_id
                )
            )

            selected_service = cursor.fetchone()

            if not selected_service:

                flash(
                    "The selected technician service is not available.",
                    "error"
                )

                return redirect(
                    url_for("repair_services")
                )

            # ---------------------------------------------
            # FINAL SERVICE DATA
            # ---------------------------------------------

            technician_id = selected_service[
                "technician_id"
            ]

            service_id = selected_service[
                "service_id"
            ]

            service_name = selected_service[
                "service_name"
            ]

            technician_user_id = selected_service[
                "technician_user_id"
            ]

            # ---------------------------------------------
            # CREATE REPAIR REQUEST
            # ---------------------------------------------

            cursor.execute(
                """
                INSERT INTO repair_requests
                (
                    customer_id,
                    device_id,
                    service_name,
                    technician_id,
                    service_type,
                    problem_description,
                    preferred_date,
                    preferred_time,
                    service_address,
                    city,
                    pincode,
                    status
                )
                VALUES
                (
                    %s,
                    %s,
                    %s,
                    %s,
                    %s,
                    %s,
                    %s,
                    %s,
                    %s,
                    %s,
                    %s,
                    'Pending'
                )
                """,
                (
                    customer_id,
                    device_id,
                    service_name,
                    technician_id,
                    service_type,
                    problem_description,
                    preferred_date,
                    preferred_time,
                    service_address,
                    city,
                    pincode
                )
            )
            repair_request_id = cursor.lastrowid

            connection.commit()

            # =================================================
            # CUSTOMER NOTIFICATION - REQUEST SUBMITTED
            # =================================================

            try:

                if service_type.strip().lower() == "home visit":

                    customer_notification_message = (
                        "Your Home Visit repair request has been submitted successfully "
                        "and is waiting for technician acceptance."
                    )

                else:

                    customer_notification_message = (
                        "Your Drop-off repair request has been submitted successfully "
                        "and is waiting for technician acceptance."
                    )

                customer_notification_result = create_notification(
                    user_id,
                    "Request Submitted",
                    customer_notification_message,
                    repair_request_id
                )

                print("\n====================================")
                print("CUSTOMER REQUEST SUBMITTED NOTIFICATION")
                print("CUSTOMER USER ID :", user_id)
                print("REQUEST ID       :", repair_request_id)
                print("SERVICE TYPE     :", service_type)
                print(
                        "NOTIFICATION RESULT :",
                        customer_notification_result
                    )
                print("====================================")

            except Exception as customer_notification_error:

                print("\n====================================")
                print("CUSTOMER NOTIFICATION ERROR")
                print(customer_notification_error)
                print("====================================")

            # ---------------------------------------------
            # DEBUG
            # ---------------------------------------------

            print("\n====================================")
            print("REPAIR REQUEST CREATED")
            print("REQUEST ID       :", repair_request_id)
            print("CUSTOMER ID      :", customer_id)
            print("USER ID          :", user_id)
            print("SERVICE ID       :", service_id)
            print("SERVICE NAME     :", service_name)
            print("SERVICE TYPE     :", service_type)
            print("TECHNICIAN ID    :", technician_id)
            print("TECHNICIAN USER  :", technician_user_id)
            print("STATUS           : Pending")
            print("====================================")

        except mysql.connector.Error as error:

            if connection:
                connection.rollback()

            print("\n====================================")
            print("CREATE REPAIR REQUEST MYSQL ERROR")
            print(error)
            print("====================================")

            flash(
                "Unable to submit the repair request.",
                "error"
            )

            return redirect(
                url_for(
                    "create_repair_request",
                    service_id=service_id,
                    technician_id=technician_id,
                    service_name=service_name
                )
            )

        except Exception as error:

            if connection:
                connection.rollback()

            print("\n====================================")
            print("CREATE REPAIR REQUEST ERROR")
            print(error)
            print("====================================")

            flash(
                "Unable to submit the repair request.",
                "error"
            )

            return redirect(
                url_for(
                    "create_repair_request",
                    service_id=service_id,
                    technician_id=technician_id,
                    service_name=service_name
                )
            )

        finally:

            if cursor:
                cursor.close()

            if connection:
                connection.close()

        # =================================================
        # NOTIFY ONLY SELECTED TECHNICIAN
        # =================================================

        notification_result = create_notification(
            technician_user_id,
            "New Repair Request",
            f"A customer has sent you a repair request for {service_name}. Please review and accept or decline it.",
            repair_request_id
        )

        print(
            "TARGETED TECHNICIAN NOTIFICATION :",
            notification_result
        )

        print(
            "NOTIFIED TECHNICIAN USER ID       :",
            technician_user_id
        )

        flash(
            "Repair request submitted successfully.",
            "success"
        )

        return redirect(
            url_for("customer_dashboard")
        )

    # =====================================================
    # SHOW REPAIR REQUEST PAGE
    # =====================================================

    return render_template(
        "repair_request.html",

        devices=devices,

        service_id=service_id,

        technician_id=technician_id,

        service_name=service_name,

        technician_name=technician_name,

        technician_email=technician_email,

        technician_phone=technician_phone
    )
# =========================================================
# REPAIR REQUEST SUCCESS
# =========================================================

@app.route(
    "/customer/repair-request/success/<int:request_id>"
)
def repair_request_success(request_id):

    if "user_id" not in session:

        return redirect(
            url_for("login")
        )


    if session.get(
        "role",
        ""
    ).strip().lower() != "customer":

        session.clear()

        return redirect(
            url_for("login")
        )


    customer_id = get_customer_id_from_user_id(session.get("user_id"))

    connection = None
    cursor = None


    try:

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )


        cursor.execute(
            """
            SELECT
                r.id,
                r.service_name,
                r.status,
                r.preferred_date,
                r.preferred_time,
                d.device_type,
                d.brand,
                d.model
            FROM repair_requests r
            INNER JOIN devices d
                ON r.device_id = d.id
            WHERE r.id = %s
            AND r.customer_id = %s
            LIMIT 1
            """,
            (
                request_id,
                customer_id
            )
        )


        repair_request = cursor.fetchone()


        if not repair_request:

            flash(
                "Repair request could not be found.",
                "error"
            )

            return redirect(
                url_for("repair_services")
            )


        return render_template(
            "repair_request_success.html",
            repair_request=repair_request
        )


    except mysql.connector.Error as error:

        print(
            "REPAIR REQUEST SUCCESS ERROR:",
            error
        )

        flash(
            "Unable to load repair request.",
            "error"
        )

        return redirect(
            url_for("repair_services")
        )


    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()


    # -----------------------------------------------------
    # OPEN REPAIR SERVICES PAGE
    # -----------------------------------------------------

    return render_template(
        "repair_services.html",
        services=services,
        full_name=session.get("full_name"),
        email=session.get("email")
    )




# =========================================================
# TECHNICIAN - SETTINGS
# =========================================================

@app.route(
    "/technician/settings",
    methods=["GET"]
)
def technician_settings():

    # =====================================================
    # LOGIN CHECK
    # =====================================================

    if "user_id" not in session:

        flash(
            "Please login to access settings.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    # =====================================================
    # TECHNICIAN ROLE CHECK
    # =====================================================

    if session.get(
        "role",
        ""
    ).strip().lower() != "technician":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    # =====================================================
    # OPEN TECHNICIAN SETTINGS
    # =====================================================

    return render_template(
        "technician_settings.html",
        full_name=session.get(
            "full_name",
            "Technician"
        )
    )

# =========================================================
# TECHNICIAN - NOTIFICATION PREFERENCES
# =========================================================

@app.route(
    "/technician/settings/notifications",
    methods=["GET", "POST"]
)
def technician_notification_preferences():

    # =====================================================
    # LOGIN CHECK
    # =====================================================

    if "user_id" not in session:

        flash(
            "Please login to manage notification preferences.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    # =====================================================
    # TECHNICIAN ROLE CHECK
    # =====================================================

    if session.get(
        "role",
        ""
    ).strip().lower() != "technician":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    technician_user_id = session.get("user_id")

    connection = None
    cursor = None

    try:

        # =================================================
        # DATABASE CONNECTION
        # =================================================

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        # =================================================
        # SAVE PREFERENCES
        # =================================================

        if request.method == "POST":

            repair_request_notifications = (
                1
                if request.form.get(
                    "repair_request_notifications"
                )
                else 0
            )

            dashboard_notifications = (
                1
                if request.form.get(
                    "dashboard_notifications"
                )
                else 0
            )

            email_notifications = (
                1
                if request.form.get(
                    "email_notifications"
                )
                else 0
            )

            important_updates = (
                1
                if request.form.get(
                    "important_updates"
                )
                else 0
            )

            # ---------------------------------------------
            # INSERT OR UPDATE
            # ---------------------------------------------

            cursor.execute(
                """
                INSERT INTO technician_notification_preferences
                (
                    user_id,
                    repair_request_notifications,
                    dashboard_notifications,
                    email_notifications,
                    important_updates
                )
                VALUES
                (
                    %s,
                    %s,
                    %s,
                    %s,
                    %s
                )
                ON DUPLICATE KEY UPDATE
                    repair_request_notifications =
                        VALUES(repair_request_notifications),
                    dashboard_notifications =
                        VALUES(dashboard_notifications),
                    email_notifications =
                        VALUES(email_notifications),
                    important_updates =
                        VALUES(important_updates)
                """,
                (
                    technician_user_id,
                    repair_request_notifications,
                    dashboard_notifications,
                    email_notifications,
                    important_updates
                )
            )

            connection.commit()

            flash(
                "Notification preferences saved successfully.",
                "success"
            )

            return redirect(
                url_for(
                    "technician_notification_preferences"
                )
            )

        # =================================================
        # LOAD CURRENT PREFERENCES
        # =================================================

        cursor.execute(
            """
            SELECT
                repair_request_notifications,
                dashboard_notifications,
                email_notifications,
                important_updates
            FROM technician_notification_preferences
            WHERE user_id = %s
            LIMIT 1
            """,
            (
                technician_user_id,
            )
        )

        preferences = cursor.fetchone()

        # =================================================
        # DEFAULT PREFERENCES FOR EVERY TECHNICIAN
        # =================================================

        if not preferences:

            cursor.execute(
                """
                INSERT INTO technician_notification_preferences
                (
                    user_id,
                    repair_request_notifications,
                    dashboard_notifications,
                    email_notifications,
                    important_updates
                )
                VALUES
                (
                    %s,
                    1,
                    1,
                    1,
                    1
                )
                """,
                (
                    technician_user_id,
                )
            )

            connection.commit()

            preferences = {
                "repair_request_notifications": 1,
                "dashboard_notifications": 1,
                "email_notifications": 1,
                "important_updates": 1
            }

        # =================================================
        # OPEN PAGE
        # =================================================

        return render_template(
            "technician_notification_preferences.html",
            preferences=preferences,
            full_name=session.get(
                "full_name",
                "Technician"
            )
        )

    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("TECHNICIAN NOTIFICATION PREFERENCES MYSQL ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to save notification preferences.",
            "error"
        )

        return redirect(
            url_for("technician_settings")
        )

    except Exception as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("TECHNICIAN NOTIFICATION PREFERENCES ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to load notification preferences.",
            "error"
        )

        return redirect(
            url_for("technician_settings")
        )

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()


# =========================================================
# TECHNICIAN - APPEARANCE
# =========================================================

@app.route(
    "/technician/appearance",
    methods=["GET", "POST"]
)
def technician_appearance():

    # =====================================================
    # LOGIN CHECK
    # =====================================================

    if "user_id" not in session:

        flash(
            "Please login to access appearance settings.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    # =====================================================
    # TECHNICIAN ROLE CHECK
    # =====================================================

    if session.get(
        "role",
        ""
    ).strip().lower() != "technician":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    technician_user_id = session.get(
        "user_id"
    )

    connection = None
    cursor = None

    try:

        # =================================================
        # DATABASE CONNECTION
        # =================================================

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        # =================================================
        # SAVE APPEARANCE
        # =================================================

        if request.method == "POST":

            theme = request.form.get(
                "theme",
                "system"
            ).strip().lower()

            allowed_themes = [
                "light",
                "dark",
                "system"
            ]

            if theme not in allowed_themes:
                theme = "system"

            # ---------------------------------------------
            # INSERT OR UPDATE
            # ---------------------------------------------

            cursor.execute(
                """
                INSERT INTO technician_appearance_preferences
                (
                    user_id,
                    theme
                )
                VALUES
                (
                    %s,
                    %s
                )
                ON DUPLICATE KEY UPDATE
                    theme = VALUES(theme)
                """,
                (
                    technician_user_id,
                    theme
                )
            )

            connection.commit()

            return redirect(
                url_for(
                    "technician_appearance"
                )
            )

        # =================================================
        # LOAD SAVED APPEARANCE
        # =================================================

        cursor.execute(
            """
            SELECT
                theme
            FROM technician_appearance_preferences
            WHERE user_id = %s
            LIMIT 1
            """,
            (
                technician_user_id,
            )
        )

        preference = cursor.fetchone()

        current_theme = "system"

        if (
            preference
            and preference.get("theme")
        ):

            current_theme = (
                preference["theme"]
                .strip()
                .lower()
            )

        if current_theme not in [
            "light",
            "dark",
            "system"
        ]:

            current_theme = "system"

        # =================================================
        # OPEN APPEARANCE PAGE
        # =================================================

        return render_template(
            "technician_appearance.html",
            full_name=session.get(
                "full_name",
                "Technician"
            ),
            current_theme=current_theme,
            technician_theme=current_theme
        )

    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("TECHNICIAN APPEARANCE MYSQL ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to save appearance settings.",
            "error"
        )

        return redirect(
            url_for("technician_settings")
        )

    except Exception as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("TECHNICIAN APPEARANCE ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to load appearance settings.",
            "error"
        )

        return redirect(
            url_for("technician_settings")
        )

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()

# =========================================================
# TECHNICIAN - PRIVACY & SECURITY
# =========================================================

@app.route(
    "/technician/privacy-security",
    methods=["GET", "POST"]
)
def technician_privacy_security():

    # =====================================================
    # LOGIN CHECK
    # =====================================================

    if "user_id" not in session:

        flash(
            "Please login first.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    # =====================================================
    # TECHNICIAN ROLE CHECK
    # =====================================================

    if session.get(
        "role",
        ""
    ).strip().lower() != "technician":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    connection = None
    cursor = None

    try:

        # =================================================
        # POST - CHANGE PASSWORD
        # =================================================

        if request.method == "POST":

            current_password = request.form.get(
                "current_password",
                ""
            ).strip()

            new_password = request.form.get(
                "new_password",
                ""
            ).strip()

            confirm_password = request.form.get(
                "confirm_password",
                ""
            ).strip()

            # ---------------------------------------------
            # REQUIRED FIELDS
            # ---------------------------------------------

            if not current_password:
                flash(
                    "Please enter your current password.",
                    "error"
                )

                return redirect(
                    url_for(
                        "technician_privacy_security"
                    )
                )

            if not new_password:
                flash(
                    "Please enter your new password.",
                    "error"
                )

                return redirect(
                    url_for(
                        "technician_privacy_security"
                    )
                )

            if not confirm_password:
                flash(
                    "Please confirm your new password.",
                    "error"
                )

                return redirect(
                    url_for(
                        "technician_privacy_security"
                    )
                )

            # ---------------------------------------------
            # NEW PASSWORD LENGTH
            # ---------------------------------------------

            if len(new_password) < 6:

                flash(
                    "New password must contain at least 6 characters.",
                    "error"
                )

                return redirect(
                    url_for(
                        "technician_privacy_security"
                    )
                )

            # ---------------------------------------------
            # PASSWORD MATCH
            # ---------------------------------------------

            if new_password != confirm_password:

                flash(
                    "New password and confirm password do not match.",
                    "error"
                )

                return redirect(
                    url_for(
                        "technician_privacy_security"
                    )
                )

            # ---------------------------------------------
            # CURRENT AND NEW PASSWORD SAME
            # ---------------------------------------------

            if current_password == new_password:

                flash(
                    "New password must be different from your current password.",
                    "error"
                )

                return redirect(
                    url_for(
                        "technician_privacy_security"
                    )
                )

            # =================================================
            # DATABASE CONNECTION
            # =================================================

            connection = get_db_connection()

            cursor = connection.cursor(
                dictionary=True
            )

            # =================================================
            # GET CURRENT TECHNICIAN USER
            # =================================================

            cursor.execute(
                """
                SELECT
                    id,
                    password_hash,
                    role
                FROM users
                WHERE id = %s
                LIMIT 1
                """,
                (
                    session["user_id"],
                )
            )

            user = cursor.fetchone()

            # =================================================
            # USER NOT FOUND
            # =================================================

            if not user:

                flash(
                    "Technician account was not found.",
                    "error"
                )

                return redirect(
                    url_for("login")
                )

            # =================================================
            # ROLE VALIDATION
            # =================================================

            if str(
                user.get("role", "")
            ).strip().lower() != "technician":

                session.clear()

                flash(
                    "Unauthorized access.",
                    "error"
                )

                return redirect(
                    url_for("login")
                )

            # =================================================
            # CHECK CURRENT PASSWORD
            # =================================================

            stored_password_hash = user.get(
                "password_hash"
            )

            if not stored_password_hash:

                flash(
                    "Current password information was not found.",
                    "error"
                )

                return redirect(
                    url_for(
                        "technician_privacy_security"
                    )
                )

            if not check_password_hash(
                stored_password_hash,
                current_password
            ):

                flash(
                    "Current password is incorrect.",
                    "error"
                )

                return redirect(
                    url_for(
                        "technician_privacy_security"
                    )
                )

            # =================================================
            # GENERATE NEW PASSWORD HASH
            # =================================================

            new_password_hash = generate_password_hash(
                new_password
            )

            # =================================================
            # UPDATE PASSWORD
            # =================================================

            cursor.execute(
                """
                UPDATE users
                SET password_hash = %s
                WHERE id = %s
                  AND role = 'technician'
                """,
                (
                    new_password_hash,
                    session["user_id"]
                )
            )

            # =================================================
            # CHECK UPDATE
            # =================================================

            if cursor.rowcount == 0:

                connection.rollback()

                flash(
                    "Unable to change your password.",
                    "error"
                )

                return redirect(
                    url_for(
                        "technician_privacy_security"
                    )
                )

            # =================================================
            # SAVE
            # =================================================

            connection.commit()

            print("\n====================================")
            print("TECHNICIAN PASSWORD CHANGED")
            print(
                "USER ID :",
                session["user_id"]
            )
            print(
                "NAME    :",
                session.get(
                    "full_name",
                    "Technician"
                )
            )
            print("====================================")

            flash(
                "Password changed successfully.",
                "success"
            )

            return redirect(
                url_for(
                    "technician_privacy_security"
                )
            )

        # =====================================================
        # GET - OPEN PRIVACY & SECURITY PAGE
        # =====================================================

        return render_template(
            "technician_privacy_security.html",
            full_name=session.get(
                "full_name",
                "Technician"
            ),
            email=session.get(
                "email",
                ""
            )
        )

    # =====================================================
    # MYSQL ERROR
    # =====================================================

    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print(
            "TECHNICIAN PRIVACY SECURITY MYSQL ERROR"
        )
        print(error)
        print("====================================")

        flash(
            "Unable to process your password request.",
            "error"
        )

        return redirect(
            url_for(
                "technician_privacy_security"
            )
        )

    # =====================================================
    # GENERAL ERROR
    # =====================================================

    except Exception as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print(
            "TECHNICIAN PRIVACY SECURITY ERROR"
        )
        print(error)
        print("====================================")

        flash(
            "Unable to process your password request.",
            "error"
        )

        return redirect(
            url_for(
                "technician_privacy_security"
            )
        )

    # =====================================================
    # CLOSE DATABASE
    # =====================================================

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()

# =========================================================
# TECHNICIAN - CHANGE PASSWORD
# =========================================================

@app.route(
    "/technician/change-password",
    methods=["GET", "POST"]
)
def technician_change_password():

    # =====================================================
    # LOGIN CHECK
    # =====================================================

    if "user_id" not in session:

        flash(
            "Please login first.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    # =====================================================
    # TECHNICIAN ROLE CHECK
    # =====================================================

    if session.get(
        "role",
        ""
    ).strip().lower() != "technician":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    # =====================================================
    # GET REQUEST
    # =====================================================

    if request.method == "GET":

        return render_template(
            "technician_change_password.html",
            full_name=session.get(
                "full_name",
                "Technician"
            )
        )

    # =====================================================
    # FORM DATA
    # =====================================================

    current_password = request.form.get(
        "current_password",
        ""
    )

    new_password = request.form.get(
        "new_password",
        ""
    )

    confirm_password = request.form.get(
        "confirm_password",
        ""
    )

    # =====================================================
    # EMPTY CURRENT PASSWORD
    # =====================================================

    if not current_password:

        flash(
            "Please enter your current password.",
            "error"
        )

        return redirect(
            url_for("technician_change_password")
        )

    # =====================================================
    # EMPTY NEW PASSWORD
    # =====================================================

    if not new_password:

        flash(
            "Please enter your new password.",
            "error"
        )

        return redirect(
            url_for("technician_change_password")
        )

    # =====================================================
    # EMPTY CONFIRM PASSWORD
    # =====================================================

    if not confirm_password:

        flash(
            "Please confirm your new password.",
            "error"
        )

        return redirect(
            url_for("technician_change_password")
        )

    # =====================================================
    # PASSWORD LENGTH
    # =====================================================

    if len(new_password) < 6:

        flash(
            "New password must contain at least 6 characters.",
            "error"
        )

        return redirect(
            url_for("technician_change_password")
        )

    # =====================================================
    # PASSWORD MATCH
    # =====================================================

    if new_password != confirm_password:

        flash(
            "New password and confirm password do not match.",
            "error"
        )

        return redirect(
            url_for("technician_change_password")
        )

    # =====================================================
    # SAME PASSWORD
    # =====================================================

    if current_password == new_password:

        flash(
            "New password must be different from current password.",
            "error"
        )

        return redirect(
            url_for("technician_change_password")
        )

    connection = None
    cursor = None

    try:

        # =================================================
        # DATABASE CONNECTION
        # =================================================

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        # =================================================
        # GET LOGGED-IN TECHNICIAN
        # =================================================

        cursor.execute(
            """
            SELECT
                id,
                full_name,
                email,
                password_hash,
                role
            FROM users
            WHERE id = %s
              AND LOWER(TRIM(role)) = 'technician'
            LIMIT 1
            """,
            (
                session["user_id"],
            )
        )

        technician = cursor.fetchone()

        # =================================================
        # TECHNICIAN NOT FOUND
        # =================================================

        if not technician:

            flash(
                "Technician account was not found.",
                "error"
            )

            return redirect(
                url_for("login")
            )

        # =================================================
        # GET STORED PASSWORD
        # =================================================

        stored_password_hash = technician.get(
            "password_hash"
        )

        if not stored_password_hash:

            flash(
                "Current password could not be verified.",
                "error"
            )

            return redirect(
                url_for("technician_change_password")
            )

        # =================================================
        # VERIFY CURRENT PASSWORD
        # =================================================

        if not check_password_hash(
            stored_password_hash,
            current_password
        ):

            flash(
                "Current password is incorrect.",
                "error"
            )

            return redirect(
                url_for("technician_change_password")
            )

        # =================================================
        # CREATE NEW PASSWORD HASH
        # =================================================

        new_password_hash = generate_password_hash(
            new_password
        )

        # =================================================
        # UPDATE ONLY LOGGED-IN TECHNICIAN
        # =================================================

        cursor.execute(
            """
            UPDATE users
            SET password_hash = %s
            WHERE id = %s
              AND LOWER(TRIM(role)) = 'technician'
            LIMIT 1
            """,
            (
                new_password_hash,
                session["user_id"]
            )
        )

        # =================================================
        # CHECK UPDATE
        # =================================================

        if cursor.rowcount == 0:

            connection.rollback()

            flash(
                "Password could not be changed.",
                "error"
            )

            return redirect(
                url_for("technician_change_password")
            )

        # =================================================
        # SAVE
        # =================================================

        connection.commit()

        print("\n====================================")
        print("TECHNICIAN PASSWORD CHANGED")
        print(
            "USER ID :",
            session["user_id"]
        )
        print(
            "NAME    :",
            technician["full_name"]
        )
        print(
            "EMAIL   :",
            technician["email"]
        )
        print("====================================")

        # =================================================
        # SUCCESS
        # =================================================

        flash(
            "Password changed successfully.",
            "success"
        )

        return redirect(
            url_for("technician_privacy_security")
        )

    # =====================================================
    # MYSQL ERROR
    # =====================================================

    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("TECHNICIAN CHANGE PASSWORD MYSQL ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to change password.",
            "error"
        )

        return redirect(
            url_for("technician_change_password")
        )

    # =====================================================
    # GENERAL ERROR
    # =====================================================

    except Exception as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("TECHNICIAN CHANGE PASSWORD ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to change password.",
            "error"
        )

        return redirect(
            url_for("technician_change_password")
        )

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()

# =========================================================
# TECHNICIAN - ACCOUNT SETTINGS
# =========================================================

@app.route(
    "/technician/account",
    methods=["GET"]
)
def technician_account():

    # =====================================================
    # LOGIN CHECK
    # =====================================================

    if "user_id" not in session:

        flash(
            "Please login to access your account.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    # =====================================================
    # TECHNICIAN ROLE CHECK
    # =====================================================

    if session.get(
        "role",
        ""
    ).strip().lower() != "technician":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    # =====================================================
    # IMPORTANT
    # USE CURRENTLY LOGGED-IN TECHNICIAN USER ID
    # =====================================================

    technician_user_id = session.get(
        "user_id"
    )

    connection = None
    cursor = None

    try:

        # =================================================
        # DATABASE CONNECTION
        # =================================================

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        # =================================================
        # GET CURRENT TECHNICIAN ACCOUNT
        # =================================================

        cursor.execute(
            """
            SELECT
                u.id,
                u.full_name,
                u.email,
                u.phone,
                u.role,

                t.id AS technician_id,
                t.experience,
                t.skills,
                t.specialization,
                t.service_area,
                t.availability,
                t.service_charge

            FROM users u

            LEFT JOIN technicians t
                ON u.id = t.user_id

            WHERE u.id = %s

              AND LOWER(TRIM(u.role))
                  = 'technician'

            LIMIT 1
            """,
            (
                technician_user_id,
            )
        )

        technician = cursor.fetchone()

        # =================================================
        # TECHNICIAN NOT FOUND
        # =================================================

        if not technician:

            flash(
                "Technician account could not be found.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_settings"
                )
            )

        # =================================================
        # OPEN ACCOUNT PAGE
        # =================================================

        return render_template(
            "technician_account.html",

            technician=technician,

            full_name=technician.get(
                "full_name",
                session.get(
                    "full_name",
                    "Technician"
                )
            )
        )

    # =====================================================
    # MYSQL ERROR
    # =====================================================

    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("TECHNICIAN ACCOUNT MYSQL ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to load technician account.",
            "error"
        )

        return redirect(
            url_for(
                "technician_settings"
            )
        )

    # =====================================================
    # GENERAL ERROR
    # =====================================================

    except Exception as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("TECHNICIAN ACCOUNT ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to load technician account.",
            "error"
        )

        return redirect(
            url_for(
                "technician_settings"
            )
        )

    # =====================================================
    # CLOSE DATABASE
    # =====================================================

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()
# =========================================================
# TECHNICIAN DASHBOARD
# =========================================================

@app.route(
    "/technician/dashboard",
    methods=["GET"]
)
def technician_dashboard():

    print("\n====================================")
    print("TECHNICIAN DASHBOARD OPEN")
    print("SESSION :", dict(session))
    print("====================================")

    # =====================================================
    # LOGIN CHECK
    # =====================================================

    if "user_id" not in session:

        flash(
            "Please login first.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    # =====================================================
    # TECHNICIAN ROLE CHECK
    # =====================================================

    if session.get(
        "role",
        ""
    ).strip().lower() != "technician":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    user_id = session.get(
        "user_id"
    )

    connection = None
    cursor = None

    try:

        # =================================================
        # DATABASE CONNECTION
        # =================================================

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        # =================================================
        # GET TECHNICIAN PROFILE
        # =================================================

        cursor.execute(
            """
            SELECT

                u.id,
                u.full_name,
                u.email,
                u.phone,
                u.role,

                t.id AS technician_id,
                t.experience,
                t.skills,
                t.specialization,
                t.service_area,
                t.availability,
                t.service_charge

            FROM users u

            LEFT JOIN technicians t
                ON u.id = t.user_id

            WHERE u.id = %s
              AND LOWER(TRIM(u.role)) = 'technician'

            LIMIT 1
            """,
            (
                user_id,
            )
        )

        technician = cursor.fetchone()

        print(
            "TECHNICIAN DATA :",
            technician
        )

        # =================================================
        # TECHNICIAN NOT FOUND
        # =================================================

        if not technician:

            session.clear()

            flash(
                "Technician profile was not found.",
                "error"
            )

            return redirect(
                url_for("login")
            )

        # =================================================
        # ACTUAL TECHNICIAN ID
        # =================================================

        technician_id = technician.get(
            "technician_id"
        )

        print(
            "ACTUAL TECHNICIAN ID :",
            technician_id
        )

        # =================================================
        # DEFAULT VALUES
        # =================================================

        total_requests = 0
        pending_requests = 0
        accepted_requests = 0
        active_repairs = 0
        completed_repairs = 0
        payment_receipt_count = 0
        cancelled_requests = 0

        accepted_repairs = []

        home_visit_count = 0
        drop_off_count = 0

        review_count = 0
        average_rating = 0

        # =================================================
        # REPAIR REQUEST DATA
        # =================================================

        if technician_id:

            # =================================================
            # TOTAL REQUESTS
            # =================================================

            cursor.execute(
                """
                SELECT COUNT(*) AS total

                FROM repair_requests

                WHERE technician_id = %s
                """,
                (
                    technician_id,
                )
            )

            result = cursor.fetchone()

            if result:

                total_requests = int(
                    result["total"] or 0
                )

            # =================================================
            # PENDING COUNT
            # =================================================

            cursor.execute(
                """
                SELECT COUNT(*) AS total

                FROM repair_requests

                WHERE technician_id = %s

                  AND LOWER(
                        TRIM(
                            COALESCE(status, '')
                        )
                      ) = 'pending'
                """,
                (
                    technician_id,
                )
            )

            result = cursor.fetchone()

            if result:

                pending_requests = int(
                    result["total"] or 0
                )

                        # =================================================
            # ACCEPTED COUNT
            #
            # HOME VISIT:
            # accepted + waiting/blank/on the way = COUNT
            # accepted + arrived = NOT COUNT
            #
            # DROP-OFF:
            # accepted = COUNT
            # =================================================

            cursor.execute(
                """
                SELECT COUNT(*) AS total
                FROM repair_requests
                WHERE technician_id = %s
                  AND LOWER(
                        TRIM(
                            COALESCE(status, '')
                        )
                      ) = 'accepted'
                  AND NOT (
                        LOWER(
                            TRIM(
                                COALESCE(service_type, '')
                            )
                        ) = 'home visit'
                        AND LOWER(
                            TRIM(
                                COALESCE(service_progress, '')
                            )
                        ) = 'arrived'
                  )

                   AND NOT (
                        LOWER(
                            TRIM(
                                COALESCE(service_type, '')
                            )
                        ) = 'drop-off'
                        AND LOWER(
                            TRIM(
                                COALESCE(service_progress, '')
                            )
                        ) = 'device received'
                    )
                ORDER BY id DESC
                """,
                (
                    technician_id,
                )
            )

            result = cursor.fetchone()

            if result:
                accepted_requests = int(
                    result["total"] or 0
                )
            else:
                accepted_requests = 0


            # =================================================
            # ACCEPTED REPAIR LIST
            #
            # HOME VISIT:
            # waiting / blank / on the way = SHOW
            # arrived = REMOVE
            #
            # DROP-OFF:
            # accepted = SHOW
            # =================================================

            cursor.execute(
                """
                SELECT *
                FROM repair_requests
                WHERE technician_id = %s
                  AND LOWER(
                        TRIM(
                            COALESCE(status, '')
                        )
                      ) = 'accepted'
                  AND NOT (
                        LOWER(
                            TRIM(
                                COALESCE(service_type, '')
                            )
                        ) = 'home visit'
                        AND LOWER(
                            TRIM(
                                COALESCE(service_progress, '')
                            )
                        ) = 'arrived'
                  )
                   AND NOT (
                       LOWER(
                            TRIM(
                                COALESCE(service_type, '')
                            )
                        ) = 'drop-off'
                        AND LOWER(
                            TRIM(
                                COALESCE(service_progress, '')
                            )
                        ) = 'device received'
                    )
                ORDER BY id DESC
                """,
                (
                    technician_id,
                )
            )

            accepted_repairs = (
                cursor.fetchall()
                or []
            )


            # =================================================
            # ACCEPTED REPAIR SERVICE TYPE COUNTS
            #
            # HOME VISIT:
            # blank / waiting / on the way = COUNT
            # arrived = NOT COUNT
            #
            # DROP-OFF:
            # accepted = COUNT
            # =================================================

            home_visit_count = 0
            drop_off_count = 0

            for repair in accepted_repairs:

                service_type = str(
                    repair.get(
                        "service_type"
                    ) or ""
                ).strip().lower()

                service_progress = str(
                    repair.get(
                        "service_progress"
                    ) or ""
                ).strip().lower()

                status = str(
                    repair.get(
                        "status"
                    ) or ""
                ).strip().lower()


                # -------------------------------------------------
                # ONLY ACCEPTED REQUESTS
                # -------------------------------------------------

                if status != "accepted":
                    continue


                # -------------------------------------------------
                # HOME VISIT
                # blank / waiting / on the way = COUNT
                # arrived = NOT COUNT
                # -------------------------------------------------

                if service_type == "home visit":

                    if service_progress in (
                        "",
                        "waiting",
                        "on the way"
                    ):
                        home_visit_count += 1


                # -------------------------------------------------
                # DROP-OFF
                # accepted = COUNT
                # -------------------------------------------------

                elif service_type == "drop-off":

                    drop_off_count += 1


            # =================================================
            # ACTIVE REPAIRS COUNT
            #
            # HOME VISIT:
            # accepted + arrived = ACTIVE
            #
            # DROP-OFF:
            # accepted + device received = ACTIVE
            #
            # NORMAL:
            # in progress = ACTIVE
            # =================================================

            cursor.execute(
                """
                SELECT COUNT(*) AS total
                FROM repair_requests
                WHERE technician_id = %s
                  AND (
                        (
                            LOWER(
                                TRIM(
                                    COALESCE(status, '')
                                )
                            ) = 'accepted'
                            AND
                            LOWER(
                                TRIM(
                                    COALESCE(service_type, '')
                                )
                            ) = 'home visit'
                            AND
                            LOWER(
                                TRIM(
                                    COALESCE(service_progress, '')
                                )
                            ) = 'arrived'
                        )

                        OR

                        (
                            LOWER(
                                TRIM(
                                    COALESCE(status, '')
                                )
                            ) = 'accepted'
                            AND
                            LOWER(
                                TRIM(
                                    COALESCE(service_type, '')
                                )
                            ) = 'drop-off'
                            AND
                            LOWER(
                                TRIM(
                                    COALESCE(service_progress, '')
                                )
                            ) = 'device received'
                        )

                        OR

                        LOWER(
                            TRIM(
                                COALESCE(status, '')
                            )
                        ) = 'in progress'
                  )
                """,
                (
                    technician_id,
                )
            )

            result = cursor.fetchone()

            if result:
                active_repairs = int(
                    result["total"] or 0
                )
            else:
                active_repairs = 0

            # =================================================
            # COMPLETED REPAIRS COUNT
            # =================================================

            cursor.execute(
                """
                SELECT COUNT(*) AS total

                FROM repair_requests

                WHERE technician_id = %s

                  AND LOWER(
                        TRIM(
                            COALESCE(status, '')
                        )
                      ) = 'completed'
                """,
                (
                    technician_id,
                )
            )

            result = cursor.fetchone()

            if result:

                completed_repairs = int(
                    result["total"] or 0
                )

            # =================================================
            # CANCELLED REPAIRS COUNT
            # =================================================

            cursor.execute(
                """
                SELECT COUNT(*) AS total

                FROM repair_requests

                WHERE technician_id = %s

                  AND LOWER(
                        TRIM(
                            COALESCE(status, '')
                        )
                      ) = 'cancelled'
                """,
                (
                    technician_id,
                )
            )

            result = cursor.fetchone()

            if result:

                cancelled_requests = int(
                    result["total"] or 0
                )


                        # =================================================
            # PAYMENT RECEIPTS COUNT
            # =================================================

            cursor.execute(
                """
                SELECT COUNT(*) AS total

                FROM payment_receipts

                WHERE technician_id = %s
                """,
                (
                    technician_id,
                )
            )

            result = cursor.fetchone()

            if result:

                payment_receipt_count = int(
                    result["total"] or 0
                )

        # =====================================================
        # REVIEWS
        # =====================================================

        if technician_id:

            try:

                cursor.execute(
                    """
                    SELECT

                        COUNT(*) AS review_count,

                        COALESCE(
                            ROUND(
                                AVG(rating),
                                1
                            ),
                            0
                        ) AS average_rating

                    FROM service_reviews sr

                    INNER JOIN repair_requests rr
                        ON sr.repair_request_id = rr.id

                    WHERE rr.technician_id = %s
                    """,
                    (
                        technician_id,
                    )
                )

                review_data = cursor.fetchone()

                if review_data:

                    review_count = int(
                        review_data[
                            "review_count"
                        ] or 0
                    )

                    average_rating = (
                        review_data[
                            "average_rating"
                        ] or 0
                    )

            except mysql.connector.Error as review_error:

                print(
                    "\n===================================="
                )

                print(
                    "TECHNICIAN REVIEW QUERY SKIPPED"
                )

                print(
                    review_error
                )

                print(
                    "===================================="
                )

                review_count = 0
                average_rating = 0

        # =====================================================
        # UNREAD NOTIFICATIONS
        # =====================================================

        cursor.execute(
            """
            SELECT COUNT(*) AS unread

            FROM notifications

            WHERE user_id = %s
              AND is_read = 0
            """,
            (
                user_id,
            )
        )

        unread_result = cursor.fetchone()

        unread_notifications = int(
            unread_result["unread"] or 0
        )

        # =====================================================
        # DEBUG
        # =====================================================

        print(
            "\n===================================="
        )

        print(
            "TECHNICIAN DASHBOARD COUNTS"
        )

        print(
            "TECHNICIAN ID :",
            technician_id
        )

        print(
            "TOTAL REQUESTS :",
            total_requests
        )

        print(
            "PENDING :",
            pending_requests
        )

        print(
            "ACCEPTED :",
            accepted_requests
        )

        print(
            "ACCEPTED LIST :",
            len(accepted_repairs)
        )

        print(
            "HOME VISITS :",
            home_visit_count
        )

        print(
            "DROP-OFFS :",
            drop_off_count
        )

        print(
            "ACTIVE :",
            active_repairs
        )

        print(
            "COMPLETED :",
            completed_repairs
        )

        print(
            "CANCELLED :",
            cancelled_requests
        )

        print(
            "REVIEWS :",
            review_count
        )

        print(
            "AVERAGE RATING :",
            average_rating
        )

        print(
            "===================================="
        )

        # =====================================================
        # RENDER DASHBOARD
        # =====================================================

        return render_template(
            "technician_dashboard.html",

            technician=technician,

            technician_id=technician_id,

            full_name=technician[
                "full_name"
            ],

            email=technician[
                "email"
            ],

            total_requests=total_requests,

            pending_requests=pending_requests,

            # IMPORTANT:
            # This is the TOTAL Accepted Repairs count.
            # Includes Home Visit + Drop-off.
            accepted_requests=accepted_requests,

            accepted_repairs=accepted_repairs,

            active_repairs=active_repairs,

            completed_repairs=completed_repairs,

            cancelled_requests=cancelled_requests,

            payment_receipt_count=payment_receipt_count,

            review_count=review_count,

            average_rating=average_rating,

            unread_notifications=unread_notifications,

            home_visit_count=home_visit_count,

            drop_off_count=drop_off_count
        )

    # =====================================================
    # MYSQL ERROR
    # =====================================================

    except mysql.connector.Error as error:

        if connection:

            connection.rollback()

        print(
            "\n===================================="
        )

        print(
            "TECHNICIAN DASHBOARD MYSQL ERROR"
        )

        print(
            error
        )

        print(
            "===================================="
        )

        flash(
            "Unable to load technician dashboard.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    # =====================================================
    # GENERAL ERROR
    # =====================================================

    except Exception as error:

        if connection:

            connection.rollback()

        print(
            "\n===================================="
        )

        print(
            "TECHNICIAN DASHBOARD ERROR"
        )

        print(
            error
        )

        print(
            "===================================="
        )

        flash(
            "Unable to load technician dashboard.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    # =====================================================
    # CLOSE DATABASE
    # =====================================================

    finally:

        if cursor:

            cursor.close()

        if connection:

            connection.close()

# =========================================================
# TECHNICIAN - VIEW OWN REPAIR REQUESTS
# =========================================================

@app.route(
    "/technician/repair-requests",
    methods=["GET"]
)
def technician_repair_requests():

    print("\n====================================")
    print("TECHNICIAN REPAIR REQUESTS OPEN")
    print("SESSION :", dict(session))
    print("====================================")

    if "user_id" not in session:

        flash(
            "Please login to view repair requests.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    if session.get(
        "role",
        ""
    ).strip().lower() != "technician":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    connection = None
    cursor = None

    try:

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        # =================================================
        # GET ACTUAL TECHNICIAN ID
        # =================================================

        cursor.execute(
            """
            SELECT id
            FROM technicians
            WHERE user_id = %s
            LIMIT 1
            """,
            (
                session["user_id"],
            )
        )

        technician = cursor.fetchone()

        if not technician:

            flash(
                "Technician profile not found.",
                "error"
            )

            return redirect(
                url_for("technician_dashboard")
            )

        technician_id = technician["id"]

        print(
            "ACTUAL TECHNICIAN ID :",
            technician_id
        )

        # =================================================
        # ONLY THIS TECHNICIAN'S REQUESTS
        # =================================================

        cursor.execute(
            """
            SELECT

                rr.id,
                rr.customer_id,
                rr.device_id,
                rr.technician_id,

                rr.service_name,
                rr.problem_description,

                rr.preferred_date,
                rr.preferred_time,

                rr.service_address,
                rr.city,
                rr.pincode,

                rr.status,
                rr.requested_at,

                u.full_name AS customer_name,
                u.email AS customer_email,
                u.phone AS customer_phone,

                d.device_type,
                d.brand,
                d.model,
                d.serial_number

            FROM repair_requests rr

            LEFT JOIN customers c
                ON rr.customer_id = c.id

            LEFT JOIN users u
                ON c.user_id = u.id

            LEFT JOIN devices d
                ON rr.device_id = d.id

            WHERE rr.technician_id = %s

            ORDER BY
                rr.requested_at DESC
            """,
            (
                technician_id,
            )
        )

        repair_requests = cursor.fetchall() or []

        # =================================================
        # COUNTS
        # =================================================

        total_requests = len(
            repair_requests
        )

        pending_requests = sum(
            1
            for repair in repair_requests
            if (repair.get("status") or "").strip().lower()
            == "pending"
        )

        accepted_requests = sum(
            1
            for repair in repair_requests
            if (repair.get("status") or "").strip().lower()
            == "accepted"
        )

        in_progress_requests = sum(
            1
            for repair in repair_requests
            if (repair.get("status") or "").strip().lower()
            == "in progress"
        )

        completed_requests = sum(
            1
            for repair in repair_requests
            if (repair.get("status") or "").strip().lower()
            == "completed"
        )

        print("\n====================================")
        print("TECHNICIAN REQUEST FILTER")
        print("TECHNICIAN ID :", technician_id)
        print("TOTAL :", total_requests)
        print(
            "REQUEST IDS :",
            [r["id"] for r in repair_requests]
        )
        print("====================================")

        return render_template(
            "technician_repair_requests.html",

            repair_requests=repair_requests,

            total_requests=total_requests,

            pending_requests=pending_requests,

            accepted_requests=accepted_requests,

            in_progress_requests=in_progress_requests,

            completed_requests=completed_requests,

            full_name=session.get(
                "full_name",
                "Technician"
            ),

            email=session.get(
                "email",
                ""
            ),

            technician_id=technician_id
        )

    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("TECHNICIAN REPAIR REQUESTS MYSQL ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to load repair requests.",
            "error"
        )

        return redirect(
            url_for("technician_dashboard")
        )

    except Exception as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("TECHNICIAN REPAIR REQUESTS ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to load repair requests.",
            "error"
        )

        return redirect(
            url_for("technician_dashboard")
        )

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()

# =========================================================
# TECHNICIAN - NEW CUSTOMER REPAIR REQUESTS
# =========================================================

@app.route(
    "/technician/new-requests",
    methods=["GET"]
)
def technician_new_requests():

    print("\n====================================")
    print("TECHNICIAN NEW REQUESTS OPEN")
    print("SESSION :", dict(session))
    print("====================================")

    # =====================================================
    # LOGIN CHECK
    # =====================================================

    if "user_id" not in session:

        flash(
            "Please login to view new repair requests.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    # =====================================================
    # TECHNICIAN ROLE CHECK
    # =====================================================

    if session.get(
        "role",
        ""
    ).strip().lower() != "technician":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    connection = None
    cursor = None

    try:

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        # =================================================
        # STEP 1:
        # LOGGED-IN USER KI TECHNICIAN ID NIKALO
        # =================================================

        cursor.execute(
            """
            SELECT
                id,
                user_id
            FROM technicians
            WHERE user_id = %s
            LIMIT 1
            """,
            (
                session["user_id"],
            )
        )

        technician = cursor.fetchone()

        if not technician:

            print("\n====================================")
            print("TECHNICIAN PROFILE NOT FOUND")
            print("USER ID :", session["user_id"])
            print("====================================")

            flash(
                "Technician profile not found.",
                "error"
            )

            return redirect(
                url_for("technician_dashboard")
            )

        # IMPORTANT:
        # repair_requests.technician_id
        # technicians.id ke saath match hoga.

        technician_id = technician["id"]

        print("\n====================================")
        print("LOGGED-IN TECHNICIAN")
        print("USER ID       :", session["user_id"])
        print("TECHNICIAN ID :", technician_id)
        print("====================================")

        # =================================================
        # STEP 2:
        # SIRF IS TECHNICIAN KI PENDING REQUESTS
        # =================================================

        cursor.execute(
            """
            SELECT

                rr.id,
                rr.customer_id,
                rr.device_id,
                rr.technician_id,

                rr.service_name,
                rr.problem_description,

                rr.preferred_date,
                rr.preferred_time,

                rr.service_address,
                rr.city,
                rr.pincode,

                rr.status,
                rr.requested_at,

                u.full_name AS customer_name,
                u.email AS customer_email,
                u.phone AS customer_phone,

                d.device_type,
                d.brand,
                d.model,
                d.serial_number

            FROM repair_requests rr

            LEFT JOIN customers c
                ON rr.customer_id = c.id

            LEFT JOIN users u
                ON c.user_id = u.id

            LEFT JOIN devices d
                ON rr.device_id = d.id

            WHERE
                rr.technician_id = %s
                AND LOWER(TRIM(rr.status)) = 'pending'

            ORDER BY
                rr.requested_at DESC
            """,
            (
                technician_id,
            )
        )

        repair_requests = cursor.fetchall()

        print("\n====================================")
        print("TECHNICIAN NEW REQUEST FILTER")
        print("TECHNICIAN ID :", technician_id)
        print(
            "NEW REQUESTS :",
            len(repair_requests)
        )
        print(
            "REQUEST IDS :",
            [request["id"] for request in repair_requests]
        )
        print("====================================")

        # =================================================
        # COUNTS
        # =================================================

        total_requests = len(
            repair_requests
        )

        pending_requests = len(
            repair_requests
        )

        accepted_requests = 0
        in_progress_requests = 0
        completed_requests = 0

        # =================================================
        # OPEN NEW REQUESTS PAGE
        # =================================================

        return render_template(
            "technician_repair_requests.html",

            repair_requests=repair_requests,

            total_requests=total_requests,

            pending_requests=pending_requests,

            accepted_requests=accepted_requests,

            in_progress_requests=in_progress_requests,

            completed_requests=completed_requests,

            full_name=session.get(
                "full_name",
                "Technician"
            ),

            email=session.get(
                "email",
                ""
            ),

            technician_id=technician_id
        )

    # =====================================================
    # MYSQL ERROR
    # =====================================================

    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("TECHNICIAN NEW REQUESTS MYSQL ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to load new repair requests.",
            "error"
        )

        return redirect(
            url_for("technician_dashboard")
        )

    # =====================================================
    # GENERAL ERROR
    # =====================================================

    except Exception as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("TECHNICIAN NEW REQUESTS ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to load new repair requests.",
            "error"
        )

        return redirect(
            url_for("technician_dashboard")
        )

    # =====================================================
    # CLOSE DATABASE
    # =====================================================

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()


# =========================================================
# TECHNICIAN - PENDING REPAIR REQUESTS
# =========================================================

@app.route(
    "/technician/pending-requests",
    methods=["GET"]
)
def technician_pending_requests():

    print("\n====================================")
    print("TECHNICIAN PENDING REQUESTS OPEN")
    print("SESSION :", dict(session))
    print("====================================")

    # =====================================================
    # LOGIN CHECK
    # =====================================================

    if "user_id" not in session:

        flash(
            "Please login first.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    # =====================================================
    # TECHNICIAN ROLE CHECK
    # =====================================================

    if session.get(
        "role",
        ""
    ).strip().lower() != "technician":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    connection = None
    cursor = None

    try:

        # =================================================
        # DATABASE CONNECTION
        # =================================================

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        # =================================================
        # STEP 1
        # LOGGED-IN USER KI ACTUAL TECHNICIAN ID
        # NIKALO
        # =================================================

        cursor.execute(
            """
            SELECT
                id,
                user_id
            FROM technicians
            WHERE user_id = %s
            LIMIT 1
            """,
            (
                session["user_id"],
            )
        )

        technician = cursor.fetchone()

        if not technician:

            print("\n====================================")
            print("TECHNICIAN PROFILE NOT FOUND")
            print("USER ID :", session["user_id"])
            print("====================================")

            flash(
                "Technician profile not found.",
                "error"
            )

            return redirect(
                url_for("technician_dashboard")
            )

        # =================================================
        # IMPORTANT
        # technicians.id = repair_requests.technician_id
        # =================================================

        technician_id = technician["id"]

        print("\n====================================")
        print("PENDING REQUEST FILTER")
        print("USER ID       :", session["user_id"])
        print("TECHNICIAN ID :", technician_id)
        print("====================================")

        # =================================================
        # STEP 2
        # ONLY THIS TECHNICIAN'S PENDING REQUESTS
        # =================================================

        cursor.execute(
            """
            SELECT

                rr.id,
                rr.customer_id,
                rr.device_id,
                rr.technician_id,

                rr.service_name,
                rr.problem_description,

                rr.preferred_date,
                rr.preferred_time,

                rr.service_address,
                rr.city,
                rr.pincode,

                rr.status,
                rr.requested_at,

                u.full_name AS customer_name,
                u.email AS customer_email,
                u.phone AS customer_phone,

                d.device_type,
                d.brand,
                d.model,
                d.serial_number

            FROM repair_requests rr

            LEFT JOIN customers c
                ON rr.customer_id = c.id

            LEFT JOIN users u
                ON c.user_id = u.id

            LEFT JOIN devices d
                ON rr.device_id = d.id

            WHERE rr.technician_id = %s

              AND LOWER(
                    TRIM(
                        rr.status
                    )
                  ) = 'pending'

            ORDER BY
                rr.requested_at DESC
            """,
            (
                technician_id,
            )
        )

        pending_requests = cursor.fetchall() or []

        # =================================================
        # EXTRA SAFETY FILTER
        # =================================================

        pending_requests = [
            request
            for request in pending_requests
            if (
                request.get("technician_id") == technician_id
                and
                (request.get("status") or "")
                .strip()
                .lower()
                == "pending"
            )
        ]

        # =================================================
        # DEBUG
        # =================================================

        print("\n====================================")
        print("TECHNICIAN PENDING REQUEST RESULT")
        print("TECHNICIAN ID :", technician_id)
        print(
            "TOTAL PENDING REQUESTS :",
            len(pending_requests)
        )
        print(
            "PENDING REQUEST IDs :",
            [
                request["id"]
                for request in pending_requests
            ]
        )
        print("====================================")

        # =================================================
        # OPEN PAGE
        # =================================================

        return render_template(

            "technician_pending_requests.html",

            pending_requests=pending_requests,

            pending_count=len(
                pending_requests
            ),

            technician_id=technician_id,

            full_name=session.get(
                "full_name",
                "Technician"
            ),

            email=session.get(
                "email",
                ""
            )
        )

    # =====================================================
    # MYSQL ERROR
    # =====================================================

    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("TECHNICIAN PENDING REQUESTS MYSQL ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to load pending repair requests.",
            "error"
        )

        return redirect(
            url_for(
                "technician_dashboard"
            )
        )

    # =====================================================
    # GENERAL ERROR
    # =====================================================

    except Exception as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("TECHNICIAN PENDING REQUESTS ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to load pending repair requests.",
            "error"
        )

        return redirect(
            url_for(
                "technician_dashboard"
            )
        )

    # =====================================================
    # CLOSE DATABASE
    # =====================================================

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()

# =========================================================
# TECHNICIAN - ACCEPTED REPAIRS
# =========================================================

@app.route("/technician/accepted-repairs", methods=["GET"])
def technician_accepted_repairs():

    if "user_id" not in session:
        flash("Please login first.", "error")
        return redirect(url_for("login"))

    if session.get("role", "").strip().lower() != "technician":
        session.clear()
        flash("Unauthorized access.", "error")
        return redirect(url_for("login"))

    connection = None
    cursor = None

    try:

        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        # =================================================
        # GET LOGGED-IN TECHNICIAN
        # =================================================

        cursor.execute(
            """
            SELECT id
            FROM technicians
            WHERE user_id = %s
            LIMIT 1
            """,
            (
                session["user_id"],
            )
        )

        technician = cursor.fetchone()

        if not technician:

            flash(
                "Technician profile was not found.",
                "error"
            )

            return redirect(
                url_for("technician_dashboard")
            )

        technician_id = technician["id"]

        # =================================================
        # ACCEPTED REPAIRS
        #
        # IMPORTANT FLOW
        #
        # HOME VISIT
        # Accepted + Waiting
        #       -> Accepted Repairs
        #
        # Accepted + On The Way
        #       -> Accepted Repairs
        #
        # Accepted + Arrived
        #       -> Active Repairs
        #
        # DROP-OFF
        # Accepted + Waiting
        #       -> Accepted Repairs
        #       -> Drop-offs
        #
        # Drop-off stays here until Receive Device.
        # =================================================

        cursor.execute(
            """
            SELECT
                rr.id,
                rr.customer_id,
                rr.device_id,
                rr.technician_id,

                rr.service_name,
                rr.service_type,
                rr.problem_description,

                rr.preferred_date,
                rr.preferred_time,

                rr.service_address,
                rr.city,
                rr.pincode,

                rr.status,
                rr.service_progress,
                rr.requested_at,

                u.full_name AS customer_name,
                u.email AS customer_email,
                u.phone AS customer_phone,

                d.device_type,
                d.brand,
                d.model,
                d.serial_number

            FROM repair_requests rr

            LEFT JOIN users u
                ON rr.customer_id = u.id

            LEFT JOIN devices d
                ON rr.device_id = d.id

            WHERE rr.technician_id = %s

              AND LOWER(
                    TRIM(
                        COALESCE(rr.status, '')
                    )
                  ) = 'accepted'

              # Home Visit becomes Active only after Arrived.
              # Therefore Accepted + Arrived is not shown here.
              AND NOT (
                    LOWER(
                        TRIM(
                            COALESCE(rr.service_type, '')
                        )
                    ) = 'home visit'

                    AND

                    LOWER(
                        TRIM(
                            COALESCE(rr.service_progress, '')
                        )
                    ) = 'arrived'
                )
                AND NOT (
                    LOWER(
                        TRIM(
                            COALESCE(rr.service_type, '')
                        )
                    ) = 'drop-off'
                    AND LOWER(
                        TRIM(
                            COALESCE(rr.service_progress, '')
                        )
                    ) = 'device received'
                )

            ORDER BY rr.requested_at DESC
            """,
            (
                technician_id,
            )
        )

        accepted_repairs = cursor.fetchall() or []

        print("\n====================================")
        print("TECHNICIAN ACCEPTED REPAIRS")
        print("TECHNICIAN ID :", technician_id)
        print("ACCEPTED COUNT :", len(accepted_repairs))
        print("====================================")

        for repair in accepted_repairs:

            print(
                "REQUEST ID :",
                repair["id"],
                "| SERVICE :",
                repair["service_name"],
                "| TYPE :",
                repair["service_type"],
                "| STATUS :",
                repair["status"],
                "| PROGRESS :",
                repair.get("service_progress")
            )

        # =================================================
        # PAGE
        # =================================================

        return render_template(
            "technician_accepted_repairs.html",

            accepted_repairs=accepted_repairs,

            accepted_count=len(accepted_repairs),

            full_name=session.get(
                "full_name",
                "Technician"
            ),

            email=session.get(
                "email",
                ""
            ),

            technician=technician,

            technician_id=technician_id
        )

    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("ACCEPTED REPAIRS MYSQL ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to load accepted repairs.",
            "error"
        )

        return redirect(
            url_for("technician_dashboard")
        )

    except Exception as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("ACCEPTED REPAIRS ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to load accepted repairs.",
            "error"
        )

        return redirect(
            url_for("technician_dashboard")
        )

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()
# =========================================================
# TECHNICIAN - HOME VISITS
# =========================================================

@app.route(
    "/technician/home-visits",
    methods=["GET"]
)
def technician_home_visits():

    if "user_id" not in session:
        flash("Please login first.", "error")
        return redirect(url_for("login"))

    if session.get("role", "").strip().lower() != "technician":
        session.clear()
        flash("Unauthorized access.", "error")
        return redirect(url_for("login"))

    connection = None
    cursor = None

    try:

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        # -----------------------------------------------------
        # GET ONLY LOGGED-IN TECHNICIAN'S HOME VISIT REQUESTS
        # -----------------------------------------------------

        cursor.execute(
            """
            SELECT
                rr.id,
                rr.customer_id,
                rr.device_id,
                rr.technician_id,

                rr.service_name,
                rr.service_type,
                rr.problem_description,

                rr.preferred_date,
                rr.preferred_time,

                rr.service_address,
                rr.city,
                rr.pincode,

                rr.status,
                rr.service_progress,
                rr.requested_at,

                u.full_name AS customer_name,
                u.email AS customer_email,
                u.phone AS customer_phone,

                d.device_type,
                d.brand,
                d.model,
                d.serial_number

            FROM repair_requests rr

            INNER JOIN technicians t
                ON rr.technician_id = t.id

            LEFT JOIN users u
                ON rr.customer_id = u.id

            LEFT JOIN devices d
                ON rr.device_id = d.id

            WHERE t.user_id = %s

              AND LOWER(TRIM(rr.service_type))
                  = 'home visit'

              AND LOWER(TRIM(rr.status))
                  = 'accepted'

              AND LOWER(TRIM(COALESCE(rr.service_progress, '')))  
                  IN ('waiting', 'on the way')

            ORDER BY
                rr.requested_at DESC
            """,
            (
                session["user_id"],
            )
        )

        home_visits = cursor.fetchall() or []

        print("\n====================================")
        print("TECHNICIAN HOME VISITS OPEN")
        print("TECHNICIAN USER ID :", session["user_id"])
        print("HOME VISIT COUNT :", len(home_visits))
        print("====================================")

        for repair in home_visits:

            print(
                "REQUEST ID :",
                repair["id"],
                "| CUSTOMER :",
                repair["customer_name"],
                "| SERVICE TYPE :",
                repair["service_type"],
                "| STATUS :",
                repair["status"]
            )

        return render_template(
            "technician_home_visits.html",

            home_visits=home_visits,

            home_visit_count=len(home_visits),

            full_name=session.get(
                "full_name",
                "Technician"
            ),

            email=session.get(
                "email",
                ""
            )
        )

    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("TECHNICIAN HOME VISITS MYSQL ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to load Home Visit requests.",
            "error"
        )

        return redirect(
            url_for("technician_dashboard")
        )

    except Exception as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("TECHNICIAN HOME VISITS ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to load Home Visit requests.",
            "error"
        )

        return redirect(
            url_for("technician_dashboard")
        )

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()

# =========================================================
# TECHNICIAN - HOME VISIT ON THE WAY
# =========================================================

@app.route(
    "/technician/home-visit/<int:request_id>/on-the-way",
    methods=["POST"]
)
def technician_home_visit_progress(request_id):

    # =====================================================
    # LOGIN CHECK
    # =====================================================

    if "user_id" not in session:

        flash(
            "Please login first.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    # =====================================================
    # TECHNICIAN ROLE CHECK
    # =====================================================

    if str(
        session.get("role", "")
    ).strip().lower() != "technician":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    connection = None
    cursor = None

    try:

        # =================================================
        # DATABASE CONNECTION
        # =================================================

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        # =================================================
        # GET LOGGED-IN TECHNICIAN ID
        # =================================================

        cursor.execute(
            """
            SELECT
                id
            FROM technicians
            WHERE user_id = %s
            LIMIT 1
            """,
            (
                session["user_id"],
            )
        )

        technician = cursor.fetchone()

        if not technician:

            flash(
                "Technician profile was not found.",
                "error"
            )

            return redirect(
                url_for("technician_dashboard")
            )

        technician_id = technician["id"]

        # =================================================
        # GET REQUEST + CUSTOMER
        # =================================================
        #
        # repair_requests.customer_id = customers.id
        #
        # customers.user_id = users.id
        #
        # notifications.user_id = users.id
        #
        # Therefore we get the correct customer user ID
        # BEFORE changing the request.
        # =================================================

        cursor.execute(
            """
            SELECT
                rr.id,
                rr.customer_id,
                rr.status,
                rr.service_type,
                rr.service_progress,

                c.user_id AS customer_user_id

            FROM repair_requests rr

            LEFT JOIN customers c
                ON rr.customer_id = c.id

            WHERE rr.id = %s
              AND rr.technician_id = %s

            LIMIT 1
            """,
            (
                request_id,
                technician_id
            )
        )

        repair = cursor.fetchone()

        if not repair:

            flash(
                "Repair request was not found.",
                "error"
            )

            return redirect(
                url_for("technician_home_visits")
            )

        # =================================================
        # CHECK REQUEST STATUS
        # =================================================

        current_status = str(
            repair.get("status") or ""
        ).strip().lower()

        current_service_type = str(
            repair.get("service_type") or ""
        ).strip().lower()

        current_progress = str(
            repair.get("service_progress") or ""
        ).strip().lower()

        customer_user_id = repair.get(
            "customer_user_id"
        )

        # =================================================
        # ONLY ACCEPTED HOME VISIT
        # =================================================

        if current_status != "accepted":

            flash(
                "This request cannot be moved On the Way.",
                "error"
            )

            return redirect(
                url_for("technician_home_visits")
            )

        if current_service_type != "home visit":

            flash(
                "This request is not a Home Visit request.",
                "error"
            )

            return redirect(
                url_for("technician_home_visits")
            )

        # =================================================
        # ALREADY ON THE WAY
        # =================================================

        if current_progress == "on the way":

            flash(
                "This Home Visit request is already On the Way.",
                "info"
            )

            return redirect(
                url_for("technician_home_visits")
            )

        # =================================================
        # ONLY WAITING / EMPTY CAN MOVE TO ON THE WAY
        # =================================================

        if current_progress not in (
            "",
            "waiting"
        ):

            flash(
                "This request cannot be moved On the Way now.",
                "error"
            )

            return redirect(
                url_for("technician_home_visits")
            )

        # =================================================
        # UPDATE HOME VISIT PROGRESS
        # =================================================
        #
        # status remains:
        #
        # Accepted
        #
        # service_progress becomes:
        #
        # on the way
        #
        # =================================================

        cursor.execute(
            """
            UPDATE repair_requests

            SET service_progress = %s

            WHERE id = %s
              AND technician_id = %s

              AND LOWER(
                    TRIM(
                        COALESCE(status, '')
                    )
                  ) = 'accepted'

              AND LOWER(
                    TRIM(
                        COALESCE(service_type, '')
                    )
                  ) = 'home visit'

              AND LOWER(
                    TRIM(
                        COALESCE(service_progress, '')
                    )
                  ) IN ('', 'waiting')
            """,
            (
                "on the way",
                request_id,
                technician_id
            )
        )

        # =================================================
        # CHECK UPDATE
        # =================================================

        if cursor.rowcount == 0:

            connection.rollback()

            flash(
                "This Home Visit request could not be moved On the Way.",
                "error"
            )

            return redirect(
                url_for("technician_home_visits")
            )

        # =================================================
        # COMMIT REQUEST UPDATE
        # =================================================

        connection.commit()

        print("\n====================================")
        print("HOME VISIT - ON THE WAY")
        print("REQUEST ID :", request_id)
        print("TECHNICIAN ID :", technician_id)
        print("CUSTOMER USER ID :", customer_user_id)
        print("OLD PROGRESS :", current_progress)
        print("NEW PROGRESS : on the way")
        print("====================================")

        # =================================================
        # CUSTOMER NOTIFICATION
        # =================================================
        #
        # IMPORTANT:
        #
        # notifications.user_id must receive users.id.
        #
        # customer_user_id above is customers.user_id,
        # which is exactly the required users.id.
        #
        # =================================================

        if customer_user_id:

            try:

                notification_result = create_notification(
                    customer_user_id,
                    "Technician On the Way",
                    "Your technician is on the way to your location.",
                    request_id
                )

                print(
                    "CUSTOMER ON THE WAY NOTIFICATION CREATED"
                )

                print(
                    "NOTIFICATION RESULT :",
                    notification_result
                )

                print(
                    "SENT TO USER ID :",
                    customer_user_id
                )

            except Exception as notification_error:

                # Do NOT undo the successful repair progress
                # update if notification creation itself fails.

                print(
                    "\n===================================="
                )

                print(
                    "ON THE WAY NOTIFICATION ERROR"
                )

                print(
                    notification_error
                )

                print(
                    "===================================="
                )

        else:

            print(
                "\n===================================="
            )

            print(
                "CUSTOMER USER ID NOT FOUND"
            )

            print(
                "CUSTOMER ID :",
                repair.get("customer_id")
            )

            print(
                "===================================="
            )

        # =================================================
        # SUCCESS
        # =================================================

        flash(
            "Home Visit marked as On the Way. Customer has been notified.",
            "success"
        )

        return redirect(
            url_for("technician_home_visits")
        )

    # =====================================================
    # MYSQL ERROR
    # =====================================================

    except mysql.connector.Error as error:

        if connection:

            connection.rollback()

        print(
            "\n===================================="
        )

        print(
            "HOME VISIT ON THE WAY MYSQL ERROR"
        )

        print(
            error
        )

        print(
            "===================================="
        )

        flash(
            "Unable to update Home Visit progress.",
            "error"
        )

        return redirect(
            url_for("technician_home_visits")
        )

    # =====================================================
    # GENERAL ERROR
    # =====================================================

    except Exception as error:

        if connection:

            connection.rollback()

        print(
            "\n===================================="
        )

        print(
            "HOME VISIT ON THE WAY ERROR"
        )

        print(
            error
        )

        print(
            "===================================="
        )

        flash(
            "Unable to update Home Visit progress.",
            "error"
        )

        return redirect(
            url_for("technician_home_visits")
        )

    # =====================================================
    # CLOSE DATABASE
    # =====================================================

    finally:

        if cursor:

            cursor.close()

        if connection:

            connection.close()

# =========================================================
# TECHNICIAN - HOME VISIT - ON THE WAY
# =========================================================

@app.route(
    "/technician/home-visit/<int:request_id>/on-the-way",
    methods=["POST"]
)
def technician_home_visit_on_the_way(request_id):

    if "user_id" not in session:

        flash(
            "Please login first.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    if str(
        session.get("role", "")
    ).strip().lower() != "technician":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    connection = None
    cursor = None

    try:

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        # -------------------------------------------------
        # GET LOGGED-IN TECHNICIAN ID
        # -------------------------------------------------

        cursor.execute(
            """
            SELECT id
            FROM technicians
            WHERE user_id = %s
            LIMIT 1
            """,
            (
                session["user_id"],
            )
        )

        technician = cursor.fetchone()

        if not technician:

            flash(
                "Technician profile was not found.",
                "error"
            )

            return redirect(
                url_for("technician_dashboard")
            )

        technician_id = technician["id"]

        # -------------------------------------------------
        # GET HOME VISIT REQUEST + CUSTOMER
        # -------------------------------------------------

        cursor.execute(
            """
            SELECT
                rr.id,
                rr.customer_id,
                rr.service_type,
                rr.status,
                rr.service_progress

            FROM repair_requests rr

            WHERE rr.id = %s

              AND rr.technician_id = %s

              AND LOWER(
                    TRIM(
                        COALESCE(rr.service_type, '')
                    )
                  ) = 'home visit'

              AND LOWER(
                    TRIM(
                        COALESCE(rr.status, '')
                    )
                  ) = 'accepted'

            LIMIT 1
            """,
            (
                request_id,
                technician_id
            )
        )

        repair_request = cursor.fetchone()

        if not repair_request:

            flash(
                "This Home Visit request could not be found.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_home_visits"
                )
            )

        customer_id = repair_request.get(
            "customer_id"
        )

        current_progress = str(
            repair_request.get(
                "service_progress"
            ) or ""
        ).strip().lower()

        # -------------------------------------------------
        # ALREADY ON THE WAY
        # -------------------------------------------------

        if current_progress == "on the way":

            flash(
                "This Home Visit request is already On the Way.",
                "info"
            )

            return redirect(
                url_for(
                    "technician_home_visits"
                )
            )

        # -------------------------------------------------
        # ONLY WAITING CAN MOVE TO ON THE WAY
        # -------------------------------------------------

        if current_progress not in (
            "",
            "waiting"
        ):

            flash(
                "This request is not ready for On the Way.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_home_visits"
                )
            )

        # -------------------------------------------------
        # UPDATE HOME VISIT
        # -------------------------------------------------

        cursor.execute(
            """
            UPDATE repair_requests

            SET service_progress = 'On the Way'

            WHERE id = %s

              AND technician_id = %s

              AND LOWER(
                    TRIM(
                        COALESCE(service_type, '')
                    )
                  ) = 'home visit'

              AND LOWER(
                    TRIM(
                        COALESCE(status, '')
                    )
                  ) = 'accepted'

              AND (
                    service_progress IS NULL
                    OR LOWER(
                        TRIM(
                            service_progress
                        )
                    ) = 'waiting'
                  )
            """,
            (
                request_id,
                technician_id
            )
        )

        # -------------------------------------------------
        # CHECK UPDATE
        # -------------------------------------------------

        if cursor.rowcount != 1:

            connection.rollback()

            flash(
                "Unable to update the repair progress.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_home_visits"
                )
            )

        # -------------------------------------------------
        # GET CUSTOMER USER ID
        # -------------------------------------------------
        #
        # repair_requests.customer_id must point to users.id
        # -------------------------------------------------

        cursor.execute(
            """
            SELECT
                id,
                role

            FROM users

            WHERE id = %s

            LIMIT 1
            """,
            (
                customer_id,
            )
        )

        customer_user = cursor.fetchone()

        if not customer_user:

            connection.rollback()

            print(
                "CUSTOMER USER NOT FOUND :",
                customer_id
            )

            flash(
                "Customer account was not found.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_home_visits"
                )
            )

        # -------------------------------------------------
        # MAKE SURE USER IS CUSTOMER
        # -------------------------------------------------

        if str(
            customer_user.get("role") or ""
        ).strip().lower() != "customer":

            connection.rollback()

            print(
                "INVALID CUSTOMER USER :",
                customer_user
            )

            flash(
                "Invalid customer account.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_home_visits"
                )
            )

        customer_user_id = customer_user["id"]

        # -------------------------------------------------
        # CHECK EXISTING ON THE WAY NOTIFICATION
        # -------------------------------------------------

        cursor.execute(
            """
            SELECT id

            FROM notifications

            WHERE user_id = %s

              AND request_id = %s

              AND LOWER(
                    TRIM(
                        COALESCE(title, '')
                    )
                  ) = 'technician on the way'

            LIMIT 1
            """,
            (
                customer_user_id,
                request_id
            )
        )

        existing_notification = cursor.fetchone()

        # -------------------------------------------------
        # CREATE ON THE WAY NOTIFICATION
        # -------------------------------------------------

        if not existing_notification:

            cursor.execute(
                """
                INSERT INTO notifications
                (
                    user_id,
                    request_id,
                    title,
                    message,
                    is_read,
                    created_at
                )

                VALUES
                (
                    %s,
                    %s,
                    %s,
                    %s,
                    %s,
                    NOW()
                )
                """,
                (
                    customer_user_id,
                    request_id,
                    "Technician On the Way",
                    "Your technician is on the way to your location.",
                    0
                )
            )

            print(
                "ON THE WAY NOTIFICATION CREATED"
            )

            print(
                "CUSTOMER USER ID :",
                customer_user_id
            )

            print(
                "REQUEST ID :",
                request_id
            )

        else:

            print(
                "ON THE WAY NOTIFICATION ALREADY EXISTS"
            )

        # -------------------------------------------------
        # COMMIT EVERYTHING
        # -------------------------------------------------

        connection.commit()

        # -------------------------------------------------
        # DEBUG
        # -------------------------------------------------

        print(
            "\n===================================="
        )

        print(
            "HOME VISIT ON THE WAY SUCCESS"
        )

        print(
            "REQUEST ID :",
            request_id
        )

        print(
            "TECHNICIAN ID :",
            technician_id
        )

        print(
            "CUSTOMER ID :",
            customer_id
        )

        print(
            "CUSTOMER USER ID :",
            customer_user_id
        )

        print(
            "NEW PROGRESS : On the Way"
        )

        print(
            "NOTIFICATION : Technician On the Way"
        )

        print(
            "===================================="
        )

        # -------------------------------------------------
        # SUCCESS
        # -------------------------------------------------

        flash(
            "Customer visit is now On the Way. Customer has been notified.",
            "success"
        )

        return redirect(
            url_for(
                "technician_home_visits"
            )
        )

    # =====================================================
    # MYSQL ERROR
    # =====================================================

    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print(
            "\n===================================="
        )

        print(
            "HOME VISIT ON THE WAY MYSQL ERROR"
        )

        print(error)

        print(
            "===================================="
        )

        flash(
            "Unable to update Home Visit status.",
            "error"
        )

        return redirect(
            url_for(
                "technician_home_visits"
            )
        )

    # =====================================================
    # GENERAL ERROR
    # =====================================================

    except Exception as error:

        if connection:
            connection.rollback()

        print(
            "\n===================================="
        )

        print(
            "HOME VISIT ON THE WAY ERROR"
        )

        print(error)

        print(
            "===================================="
        )

        flash(
            "Unable to update Home Visit status.",
            "error"
        )

        return redirect(
            url_for(
                "technician_home_visits"
            )
        )

    # =====================================================
    # CLOSE DATABASE
    # =====================================================

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()
# =========================================================
# TECHNICIAN - HOME VISIT - ARRIVED
# =========================================================

@app.route(
    "/technician/home-visit/<int:request_id>/arrived",
    methods=["POST"]
)
def technician_home_visit_arrived(request_id):

    if "user_id" not in session:

        flash(
            "Please login first.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    if str(
        session.get("role", "")
    ).strip().lower() != "technician":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    connection = None
    cursor = None

    try:

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        # -------------------------------------------------
        # GET LOGGED-IN TECHNICIAN ID
        # -------------------------------------------------

        cursor.execute(
            """
            SELECT id
            FROM technicians
            WHERE user_id = %s
            LIMIT 1
            """,
            (
                session["user_id"],
            )
        )

        technician = cursor.fetchone()

        if not technician:

            flash(
                "Technician profile was not found.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_dashboard"
                )
            )

        technician_id = technician["id"]

        # -------------------------------------------------
        # GET HOME VISIT REQUEST
        # -------------------------------------------------
        #
        # We need customer_id so that the correct customer
        # receives the Arrived notification.
        #
        # -------------------------------------------------

        cursor.execute(
            """
            SELECT
                customer_id,
                service_progress
            FROM repair_requests
            WHERE id = %s
              AND technician_id = %s
              AND LOWER(
                    TRIM(
                        COALESCE(service_type, '')
                    )
                  ) = 'home visit'
              AND LOWER(
                    TRIM(
                        COALESCE(status, '')
                    )
                  ) = 'accepted'
            LIMIT 1
            """,
            (
                request_id,
                technician_id
            )
        )

        repair_request = cursor.fetchone()

        if not repair_request:

            flash(
                "This Home Visit request could not be found.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_home_visits"
                )
            )

        customer_id = repair_request.get(
            "customer_id"
        )

        current_progress = str(
            repair_request.get(
                "service_progress"
            ) or ""
        ).strip().lower()

        # -------------------------------------------------
        # MUST BE ON THE WAY FIRST
        # -------------------------------------------------

        if current_progress != "on the way":

            flash(
                "You must mark the request On the Way first.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_home_visits"
                )
            )

        # -------------------------------------------------
        # UPDATE ARRIVED
        # -------------------------------------------------
        #
        # status remains Accepted.
        #
        # on the way -> arrived
        #
        # -------------------------------------------------

        cursor.execute(
            """
            UPDATE repair_requests

            SET service_progress = 'arrived'

            WHERE id = %s

              AND technician_id = %s

              AND LOWER(
                    TRIM(
                        COALESCE(service_type, '')
                    )
                  ) = 'home visit'

              AND LOWER(
                    TRIM(
                        COALESCE(status, '')
                    )
                  ) = 'accepted'

              AND LOWER(
                    TRIM(
                        COALESCE(service_progress, '')
                    )
                  ) = 'on the way'
            """,
            (
                request_id,
                technician_id
            )
        )

        # -------------------------------------------------
        # CHECK UPDATE
        # -------------------------------------------------

        if cursor.rowcount == 0:

            connection.rollback()

            flash(
                "This Home Visit request could not be marked as arrived.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_home_visits"
                )
            )

        # -------------------------------------------------
        # COMMIT
        # -------------------------------------------------

        connection.commit()

        print(
            "\n===================================="
        )

        print(
            "HOME VISIT ARRIVED UPDATE SUCCESS"
        )

        print(
            "REQUEST ID :",
            request_id
        )

        print(
            "TECHNICIAN ID :",
            technician_id
        )

        print(
            "CUSTOMER ID :",
            customer_id
        )

        print(
            "NEW PROGRESS : arrived"
        )

        print(
            "===================================="
        )

        # -------------------------------------------------
        # CUSTOMER USER ID
        # -------------------------------------------------

        customer_user_id = None

        if customer_id:

            customer_user_id = get_customer_user_id(
                customer_id
            )

        # -------------------------------------------------
        # CUSTOMER ARRIVED NOTIFICATION
        # -------------------------------------------------

        if customer_user_id:

            notification_result = create_notification(
                customer_user_id,
                "Technician Arrived",
                "Your technician has arrived at your location.",
                request_id
            )

            print(
                "ARRIVED NOTIFICATION RESULT :",
                notification_result
            )

            print(
                "ARRIVED NOTIFICATION SENT TO USER ID :",
                customer_user_id
            )

        else:

            print(
                "CUSTOMER USER ID NOT FOUND :",
                customer_id
            )

        # -------------------------------------------------
        # SUCCESS
        # -------------------------------------------------

        flash(
            "Home Visit marked as Arrived. Customer has been notified.",
            "success"
        )

        # -------------------------------------------------
        # KEEP YOUR EXISTING FLOW
        #
        # Arrived -> Active Repairs
        #
        # -------------------------------------------------

        return redirect(
            url_for(
                "technician_active_repairs"
            )
        )

    # =====================================================
    # MYSQL ERROR
    # =====================================================

    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print(
            "\n===================================="
        )

        print(
            "HOME VISIT ARRIVED MYSQL ERROR"
        )

        print(error)

        print(
            "===================================="
        )

        flash(
            "Unable to update Home Visit status.",
            "error"
        )

        return redirect(
            url_for(
                "technician_home_visits"
            )
        )

    # =====================================================
    # GENERAL ERROR
    # =====================================================

    except Exception as error:

        if connection:
            connection.rollback()

        print(
            "\n===================================="
        )

        print(
            "HOME VISIT ARRIVED ERROR"
        )

        print(error)

        print(
            "===================================="
        )

        flash(
            "Unable to update Home Visit status.",
            "error"
        )

        return redirect(
            url_for(
                "technician_home_visits"
            )
        )

    # =====================================================
    # CLOSE DATABASE
    # =====================================================

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()
# =========================================================
# TECHNICIAN - DROP-OFF
# =========================================================

@app.route("/technician/drop-offs", methods=["GET"])
def technician_drop_offs():

    print("\n====================================")
    print("TECHNICIAN DROP-OFFS OPEN")
    print("SESSION :", dict(session))
    print("====================================")

    # =====================================================
    # LOGIN CHECK
    # =====================================================

    if "user_id" not in session:

        flash(
            "Please login first.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    # =====================================================
    # TECHNICIAN ROLE CHECK
    # =====================================================

    if session.get(
        "role",
        ""
    ).strip().lower() != "technician":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    connection = None
    cursor = None

    try:

        # =================================================
        # DATABASE CONNECTION
        # =================================================

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        # =================================================
        # GET ACTUAL TECHNICIAN ID
        # =================================================

        cursor.execute(
            """
            SELECT
                id
            FROM technicians
            WHERE user_id = %s
            LIMIT 1
            """,
            (
                session["user_id"],
            )
        )

        technician = cursor.fetchone()

        if not technician:

            flash(
                "Technician profile not found.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_dashboard"
                )
            )

        technician_id = technician["id"]

        print(
            "TECHNICIAN ID :",
            technician_id
        )

        # =================================================
        # GET ACCEPTED DROP-OFF REQUESTS
        #
        # IMPORTANT:
        #
        # Only ACCEPTED + DROP-OFF requests appear here.
        #
        # DO NOT filter service_progress here.
        #
        # This is important because:
        #
        # Accepted
        #      ↓
        # Drop-off page
        #      ↓
        # Receive Device
        #      ↓
        # Device Received
        #      ↓
        # Active Repairs
        #
        # Once Receive Device is clicked, the request will
        # leave this page because the status/progress flow
        # is handled by the receive endpoint.
        # =================================================

        cursor.execute(
            """
            SELECT
                rr.id,
                rr.customer_id,
                rr.device_id,
                rr.technician_id,

                rr.service_name,
                rr.service_type,
                rr.problem_description,

                rr.preferred_date,
                rr.preferred_time,

                rr.service_address,
                rr.city,
                rr.pincode,

                rr.status,
                rr.service_progress,
                rr.requested_at,

                u.full_name AS customer_name,
                u.email AS customer_email,
                u.phone AS customer_phone,

                d.device_type,
                d.brand,
                d.model,
                d.serial_number

            FROM repair_requests rr

            LEFT JOIN users u
                ON rr.customer_id = u.id

            LEFT JOIN devices d
                ON rr.device_id = d.id

            WHERE rr.technician_id = %s

              AND LOWER(
                    TRIM(
                        COALESCE(rr.status, '')
                    )
                  ) = 'accepted'

              AND LOWER(
                    TRIM(
                        COALESCE(rr.service_type, '')
                    )
                  ) = 'drop-off'
              AND LOWER(
                    TRIM(
                        COALESCE(rr.service_progress, '')
                    )
                ) <> 'device received'

            ORDER BY
                rr.id DESC
            """,
            (
                technician_id,
            )
        )

        requests = cursor.fetchall() or []

        # =================================================
        # DEBUG
        # =================================================

        print(
            "DROP-OFF REQUEST COUNT :",
            len(requests)
        )

        for repair in requests:

            print(
                "REQUEST ID :",
                repair["id"],
                "| CUSTOMER :",
                repair["customer_name"],
                "| STATUS :",
                repair["status"],
                "| TYPE :",
                repair["service_type"],
                "| PROGRESS :",
                repair["service_progress"]
            )

        print(
            "===================================="
        )

        # =================================================
        # OPEN DROP-OFF PAGE
        # =================================================

        return render_template(
            "technician_drop_offs.html",

            requests=requests,

            full_name=session.get(
                "full_name",
                "Technician"
            ),

            email=session.get(
                "email",
                ""
            ),

            technician_id=technician_id
        )

    # =====================================================
    # MYSQL ERROR
    # =====================================================

    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print(
            "\n===================================="
        )

        print(
            "TECHNICIAN DROP-OFF MYSQL ERROR :",
            error
        )

        print(
            "===================================="
        )

        flash(
            "Unable to load Drop-off requests.",
            "error"
        )

        return redirect(
            url_for(
                "technician_dashboard"
            )
        )

    # =====================================================
    # GENERAL ERROR
    # =====================================================

    except Exception as error:

        if connection:
            connection.rollback()

        print(
            "\n===================================="
        )

        print(
            "TECHNICIAN DROP-OFF GENERAL ERROR :",
            error
        )

        print(
            "===================================="
        )

        flash(
            "Unable to load Drop-off requests.",
            "error"
        )

        return redirect(
            url_for(
                "technician_dashboard"
            )
        )

    # =====================================================
    # CLOSE DATABASE
    # =====================================================

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()


# =========================================================
# TECHNICIAN - RECEIVE DROP-OFF DEVICE
# =========================================================

@app.route(
    "/technician/drop-off/<int:request_id>/receive",
    methods=["POST"]
)
def technician_receive_dropoff(request_id):

    print("\n====================================")
    print("RECEIVE DROP-OFF DEVICE")
    print("REQUEST ID :", request_id)
    print("SESSION :", dict(session))
    print("====================================")

    # =====================================================
    # LOGIN CHECK
    # =====================================================

    if "user_id" not in session:

        flash(
            "Please login first.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    # =====================================================
    # TECHNICIAN ROLE CHECK
    # =====================================================

    if str(
        session.get("role", "")
    ).strip().lower() != "technician":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    connection = None
    cursor = None

    try:

        # =================================================
        # DATABASE CONNECTION
        # =================================================

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        # =================================================
        # GET ACTUAL TECHNICIAN
        # =================================================

        cursor.execute(
            """
            SELECT
                id
            FROM technicians
            WHERE user_id = %s
            LIMIT 1
            """,
            (
                session["user_id"],
            )
        )

        technician = cursor.fetchone()

        if not technician:

            flash(
                "Technician profile not found.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_dashboard"
                )
            )

        technician_id = technician["id"]

        print(
            "TECHNICIAN ID :",
            technician_id
        )

        # =================================================
        # GET DROP-OFF REQUEST
        # =================================================

        cursor.execute(
            """
            SELECT
                id,
                customer_id,
                technician_id,
                service_type,
                status,
                service_progress
            FROM repair_requests
            WHERE id = %s
            LIMIT 1
            """,
            (
                request_id,
            )
        )

        repair_request = cursor.fetchone()

        if not repair_request:

            flash(
                "Repair request was not found.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_drop_offs"
                )
            )

        # =================================================
        # CHECK TECHNICIAN OWNERSHIP
        # =================================================

        assigned_technician = repair_request[
            "technician_id"
        ]

        if (
            assigned_technician is not None
            and assigned_technician != technician_id
        ):

            flash(
                "You are not assigned to this repair request.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_drop_offs"
                )
            )

        # =================================================
        # CHECK SERVICE TYPE
        # =================================================

        service_type = str(
            repair_request["service_type"] or ""
        ).strip().lower()

        if service_type != "drop-off":

            flash(
                "This is not a Drop-off repair request.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_drop_offs"
                )
            )

        # =================================================
        # CURRENT STATUS
        # =================================================

        current_status = str(
            repair_request["status"] or ""
        ).strip().lower()

        current_progress = str(
            repair_request["service_progress"] or ""
        ).strip().lower()

        print(
            "CURRENT STATUS :",
            repair_request["status"]
        )

        print(
            "CURRENT PROGRESS :",
            repair_request["service_progress"]
        )

        # =================================================
        # ALREADY RECEIVED
        #
        # IMPORTANT:
        #
        # If the device is already:
        #
        # Accepted + Device Received
        #
        # do NOT show an error.
        #
        # Simply send technician to Active Repairs.
        # =================================================

        if (
            current_status == "accepted"
            and current_progress == "device received"
        ):

            print(
                "DEVICE ALREADY RECEIVED"
            )

            flash(
                "Device already received. You can start the repair.",
                "success"
            )

            return redirect(
                url_for(
                    "technician_active_repairs"
                )
            )

        # =================================================
        # ONLY ACCEPTED DROP-OFF CAN BE RECEIVED
        # =================================================

        if current_status != "accepted":

            flash(
                "Only an accepted Drop-off device can be received.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_drop_offs"
                )
            )

        # =================================================
        # RECEIVE DEVICE
        #
        # IMPORTANT FLOW:
        #
        # Accepted
        #     ↓
        # Device Received
        #
        # DO NOT CHANGE STATUS TO IN PROGRESS HERE.
        #
        # Technician must go to Active Repairs
        # and press Start Repair.
        # =================================================

        cursor.execute(
            """
            UPDATE repair_requests
            SET
                status = 'Accepted',
                service_progress = 'Device Received'
            WHERE id = %s
              AND technician_id = %s
              AND LOWER(
                    TRIM(
                        COALESCE(status, '')
                    )
                  ) = 'accepted'
              AND LOWER(
                    TRIM(
                        COALESCE(service_type, '')
                    )
                  ) = 'drop-off'
            """,
            (
                request_id,
                technician_id
            )
        )

        # =================================================
        # VERIFY UPDATE
        #
        # Do NOT depend only on cursor.rowcount.
        # This avoids false failure when MySQL reports
        # zero changed rows because the same value already
        # exists.
        # =================================================

        cursor.execute(
            """
            SELECT
                status,
                service_progress
            FROM repair_requests
            WHERE id = %s
              AND technician_id = %s
            LIMIT 1
            """,
            (
                request_id,
                technician_id
            )
        )

        updated_request = cursor.fetchone()

        if not updated_request:

            connection.rollback()

            flash(
                "Unable to receive the device. Please try again.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_drop_offs"
                )
            )

        updated_status = str(
            updated_request["status"] or ""
        ).strip().lower()

        updated_progress = str(
            updated_request["service_progress"] or ""
        ).strip().lower()

        # =================================================
        # VERIFY FINAL STATE
        # =================================================

        if not (
            updated_status == "accepted"
            and updated_progress == "device received"
        ):

            connection.rollback()

            print(
                "\n===================================="
            )

            print(
                "DROP-OFF RECEIVE VERIFICATION FAILED"
            )

            print(
                "REQUEST ID :",
                request_id
            )

            print(
                "STATUS :",
                updated_request["status"]
            )

            print(
                "PROGRESS :",
                updated_request["service_progress"]
            )

            print(
                "===================================="
            )

            flash(
                "Unable to receive the device. Please try again.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_drop_offs"
                )
            )

        # =================================================
        # COMMIT
        # =================================================

        connection.commit()

        print(
            "\n===================================="
        )

        print(
            "DROP-OFF DEVICE RECEIVED SUCCESSFULLY"
        )

        print(
            "REQUEST ID :",
            request_id
        )

        print(
            "TECHNICIAN ID :",
            technician_id
        )

        print(
            "NEW STATUS : Accepted"
        )

        print(
            "NEW PROGRESS : Device Received"
        )

        print(
            "===================================="
        )

        # =================================================
        # CUSTOMER NOTIFICATION
        # =================================================

        customer_id = repair_request[
            "customer_id"
        ]

        try:

            notification_result = (
                ensure_customer_repair_notifications(
                    customer_id=customer_id,
                    repair_id=request_id,
                    repair_status="Device Received"
                )
            )

            print(
                "CUSTOMER DEVICE RECEIVED NOTIFICATION RESULT :",
                notification_result
            )

        except Exception as notification_error:

            print(
                "CUSTOMER NOTIFICATION ERROR :",
                notification_error
            )

        # =================================================
        # SUCCESS
        #
        # Accepted + Device Received
        #        ↓
        # Active Repairs
        #        ↓
        # Start Repair
        # =================================================

        flash(
            "Device received successfully. You can now start the repair.",
            "success"
        )

        return redirect(
            url_for(
                "technician_active_repairs"
            )
        )

    # =====================================================
    # MYSQL ERROR
    # =====================================================

    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print(
            "\n===================================="
        )

        print(
            "RECEIVE DROP-OFF MYSQL ERROR :",
            error
        )

        print(
            "===================================="
        )

        flash(
            "Unable to receive the device. Please try again.",
            "error"
        )

        return redirect(
            url_for(
                "technician_drop_offs"
            )
        )

    # =====================================================
    # GENERAL ERROR
    # =====================================================

    except Exception as error:

        if connection:
            connection.rollback()

        print(
            "\n===================================="
        )

        print(
            "RECEIVE DROP-OFF GENERAL ERROR :",
            error
        )

        print(
            "===================================="
        )

        flash(
            "Unable to receive the device. Please try again.",
            "error"
        )

        return redirect(
            url_for(
                "technician_drop_offs"
            )
        )

    # =====================================================
    # CLOSE DATABASE
    # =====================================================

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()

# =========================================================
# TECHNICIAN - START DROP-OFF REPAIR
# =========================================================

@app.route(
    "/technician/drop-off/<int:request_id>/start",
    methods=["POST"]
)
def technician_start_dropoff_repair(request_id):

    print("\n====================================")
    print("START DROP-OFF REPAIR")
    print("REQUEST ID :", request_id)
    print("SESSION :", dict(session))
    print("====================================")

    # =====================================================
    # LOGIN CHECK
    # =====================================================

    if "user_id" not in session:

        flash(
            "Please login first.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    # =====================================================
    # TECHNICIAN ROLE CHECK
    # =====================================================

    if str(
        session.get("role", "")
    ).strip().lower() != "technician":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    connection = None
    cursor = None

    try:

        # =================================================
        # DATABASE
        # =================================================

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        # =================================================
        # GET TECHNICIAN ID
        # =================================================

        cursor.execute(
            """
            SELECT id
            FROM technicians
            WHERE user_id = %s
            LIMIT 1
            """,
            (
                session["user_id"],
            )
        )

        technician = cursor.fetchone()

        if not technician:

            flash(
                "Technician profile not found.",
                "error"
            )

            return redirect(
                url_for("technician_dashboard")
            )

        technician_id = technician["id"]

        # =================================================
        # START REPAIR
        #
        # DEVICE RECEIVED
        #       ↓
        # IN PROGRESS
        # =================================================

        cursor.execute(
            """
            UPDATE repair_requests
            SET
                status = 'In Progress',
                service_progress = 'Repair Started'
            WHERE id = %s
              AND technician_id = %s
              AND LOWER(TRIM(COALESCE(service_type, ''))) = 'drop-off'
              AND LOWER(TRIM(COALESCE(status, ''))) = 'accepted'
              AND LOWER(TRIM(COALESCE(service_progress, ''))) = 'device received'
            """,
            (
                request_id,
                technician_id
            )
        )

        if cursor.rowcount == 0:

            connection.rollback()

            flash(
                "Unable to start this repair.",
                "error"
            )

            return redirect(
                url_for("technician_active_repairs")
            )

        connection.commit()

        print("\n====================================")
        print("DROP-OFF REPAIR STARTED")
        print("REQUEST ID :", request_id)
        print("TECHNICIAN ID :", technician_id)
        print("STATUS : In Progress")
        print("PROGRESS : Repair Started")
        print("====================================")

        flash(
            "Repair started successfully.",
            "success"
        )

        return redirect(
            url_for(
                "technician_active_repairs"
            )
        )

    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("START DROP-OFF MYSQL ERROR :", error)
        print("====================================")

        flash(
            "Unable to start the repair.",
            "error"
        )

        return redirect(
            url_for(
                "technician_active_repairs"
            )
        )

    except Exception as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("START DROP-OFF ERROR :", error)
        print("====================================")

        flash(
            "Unable to start the repair.",
            "error"
        )

        return redirect(
            url_for(
                "technician_active_repairs"
            )
        )

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()

# =========================================================
# TECHNICIAN - ACTIVE REPAIRS
# =========================================================

@app.route(
    "/technician/active-repairs",
    methods=["GET"]
)
def technician_active_repairs():

    print("\n====================================")
    print("TECHNICIAN ACTIVE REPAIRS OPEN")
    print("SESSION :", dict(session))
    print("====================================")

    # =====================================================
    # LOGIN CHECK
    # =====================================================

    if "user_id" not in session:

        flash(
            "Please login first.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    # =====================================================
    # TECHNICIAN ROLE CHECK
    # =====================================================

    if str(
        session.get("role", "")
    ).strip().lower() != "technician":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    connection = None
    cursor = None

    try:

        # =================================================
        # DATABASE CONNECTION
        # =================================================

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        # =================================================
        # GET TECHNICIAN ID
        # =================================================

        cursor.execute(
            """
            SELECT id
            FROM technicians
            WHERE user_id = %s
            LIMIT 1
            """,
            (
                session["user_id"],
            )
        )

        technician = cursor.fetchone()

        if not technician:

            flash(
                "Technician profile was not found.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_dashboard"
                )
            )

        technician_id = technician["id"]

        # =================================================
        # GET ACTIVE REPAIRS
        # =================================================
        #
        # HOME VISIT:
        #
        # Accepted + Arrived
        #       ↓
        # Active Repairs
        #
        # After Start:
        #
        # In Progress
        #       ↓
        # Active Repairs
        #
        # =================================================

        cursor.execute(
            """
            SELECT

                rr.id,
                rr.customer_id,
                rr.device_id,
                rr.technician_id,

                rr.service_name,
                rr.service_type,
                rr.problem_description,

                rr.preferred_date,
                rr.preferred_time,

                rr.service_address,
                rr.city,
                rr.pincode,

                rr.status,
                rr.service_progress,
                rr.requested_at,

                u.full_name AS customer_name,
                u.email AS customer_email,
                u.phone AS customer_phone,

                d.device_type,
                d.brand,
                d.model,
                d.serial_number

            FROM repair_requests rr

            LEFT JOIN users u
                ON rr.customer_id = u.id

            LEFT JOIN devices d
                ON rr.device_id = d.id

            WHERE rr.technician_id = %s

              AND
              (
                    LOWER(TRIM(COALESCE(rr.status, ''))) = 'in progress'

                    OR

                    (
                        LOWER(TRIM(COALESCE(rr.status, ''))) = 'accepted'

                        AND

                        LOWER(
                            TRIM(
                                COALESCE(rr.service_type, '')
                            
                            )
                        ) = 'home visit'

                        AND

                        LOWER(
                            TRIM(
                                COALESCE(rr.service_progress, '')
                            )
                        ) = 'arrived'
                    )
                    OR
                    ( 
                        LOWER(TRIM(COALESCE(rr.status, ''))) = 'accepted'
                        AND
                        LOWER(
                            TRIM(
                                COALESCE(rr.service_type, '')
                            )
                        ) = 'drop-off'
                        AND
                        LOWER(
                            TRIM(
                                COALESCE(rr.service_progress, '')
                            )
                        ) = 'device received'
                    )
                )

            ORDER BY
                rr.requested_at DESC
            """,
            (
                technician_id,
            )
        )

        active_repairs = cursor.fetchall()

        # =================================================
        # DEBUG
        # =================================================

        print("\n====================================")
        print(
            "ACTIVE REPAIRS COUNT :",
            len(active_repairs)
        )

        for repair in active_repairs:

            print(
                "REQUEST ID :",
                repair["id"],
                "| SERVICE :",
                repair["service_name"],
                "| TYPE :",
                repair["service_type"],
                "| STATUS :",
                repair["status"],
                "| PROGRESS :",
                repair["service_progress"]
            )

        print("====================================")

        # =================================================
        # RENDER PAGE
        # =================================================

        return render_template(
            "technician_active_repairs.html",

            active_repairs=active_repairs,

            active_count=len(active_repairs),

            full_name=session.get(
                "full_name",
                "Technician"
            ),

            email=session.get(
                "email",
                ""
            ),

            technician=technician,

            technician_id=technician_id
        )

    # =====================================================
    # MYSQL ERROR
    # =====================================================

    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("ACTIVE REPAIRS MYSQL ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to load active repairs.",
            "error"
        )

        return redirect(
            url_for(
                "technician_dashboard"
            )
        )

    # =====================================================
    # GENERAL ERROR
    # =====================================================

    except Exception as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("ACTIVE REPAIRS ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to load active repairs.",
            "error"
        )

        return redirect(
            url_for(
                "technician_dashboard"
            )
        )

    # =====================================================
    # CLOSE DATABASE
    # =====================================================

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()
    
# =========================================================
# TECHNICIAN - ACCEPT REPAIR REQUEST
# =========================================================

@app.route(
    "/technician/repair-request/<int:request_id>/accept",
    methods=["POST"]
)
def accept_repair_request(request_id):

    print("\n====================================")
    print("ACCEPT REPAIR REQUEST")
    print("REQUEST ID :", request_id)
    print("SESSION :", dict(session))
    print("====================================")

    # -----------------------------------------------------
    # LOGIN
    # -----------------------------------------------------

    if "user_id" not in session:
        flash(
            "Please login to accept the repair request.",
            "error"
        )
        return redirect(url_for("login"))

    # -----------------------------------------------------
    # TECHNICIAN ROLE
    # -----------------------------------------------------

    if session.get("role", "").strip().lower() != "technician":
        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(url_for("login"))

    connection = None
    cursor = None

    try:

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        # -------------------------------------------------
        # GET TECHNICIAN ID
        # -------------------------------------------------

        cursor.execute(
            """
            SELECT id
            FROM technicians
            WHERE user_id = %s
            LIMIT 1
            """,
            (
                session["user_id"],
            )
        )

        technician = cursor.fetchone()

        if not technician:

            flash(
                "Technician profile was not found.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_repair_requests"
                )
            )

        technician_id = technician["id"]

        # -------------------------------------------------
        # GET REQUEST
        # -------------------------------------------------

        cursor.execute(
            """
            SELECT
                id,
                customer_id,
                technician_id,
                service_type,
                status
            FROM repair_requests
            WHERE id = %s
            LIMIT 1
            """,
            (
                request_id,
            )
        )

        repair = cursor.fetchone()

        if not repair:

            flash(
                "Repair request was not found.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_repair_requests"
                )
            )

        # -------------------------------------------------
        # CHECK TECHNICIAN OWNERSHIP
        # -------------------------------------------------

        assigned_technician = repair["technician_id"]

        if (
            assigned_technician is not None
            and assigned_technician != technician_id
        ):

            flash(
                "You are not assigned to this repair request.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_repair_requests"
                )
            )

        # -------------------------------------------------
        # ONLY PENDING CAN BE ACCEPTED
        # -------------------------------------------------

        current_status = str(
            repair["status"] or ""
        ).strip().lower()

        if current_status != "pending":

            flash(
                "This repair request is no longer pending.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_repair_request_details",
                    request_id=request_id
                )
            )

        # -------------------------------------------------
        # ACCEPT REQUEST
        # -------------------------------------------------

        cursor.execute(
            """
            UPDATE repair_requests
            SET
                technician_id = %s,
                status = 'Accepted',
                service_progress = 'Waiting'
            WHERE id = %s
              AND LOWER(TRIM(status)) = 'pending'
              AND (
                    technician_id = %s
                    OR technician_id IS NULL
                  )
            """,
            (
                technician_id,
                request_id,
                technician_id
            )
        )

        if cursor.rowcount != 1:

            connection.rollback()

            flash(
                "Unable to accept the repair request.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_repair_request_details",
                    request_id=request_id
                )
            )

        connection.commit()

        print("\n====================================")
        print("REPAIR REQUEST ACCEPTED")
        print("REQUEST ID :", request_id)
        print("TECHNICIAN ID :", technician_id)
        print("SERVICE TYPE :", repair["service_type"])
        print("====================================")

        # -------------------------------------------------
        # CUSTOMER NOTIFICATION
        # -------------------------------------------------

        try:

            ensure_customer_repair_notifications(
                customer_id=repair["customer_id"],
                repair_id=request_id,
                repair_status="Accepted"
            )

        except Exception as notification_error:

            print(
                "CUSTOMER NOTIFICATION ERROR :",
                notification_error
            )

        # -------------------------------------------------
        # SUCCESS
        # -------------------------------------------------

        flash(
            "Repair request accepted successfully.",
            "success"
        )

        return redirect(
            url_for(
                "technician_repair_request_details",
                request_id=request_id
            )
        )

    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("ACCEPT REQUEST MYSQL ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to accept the repair request.",
            "error"
        )

        return redirect(
            url_for(
                "technician_repair_requests"
            )
        )

    except Exception as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("ACCEPT REQUEST ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to accept the repair request.",
            "error"
        )

        return redirect(
            url_for(
                "technician_repair_requests"
            )
        )

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()
# =========================================================
# TECHNICIAN - HOME VISIT : ON THE WAY
# =========================================================

@app.route(
    "/technician/repair-request/<int:request_id>/on-the-way",
    methods=["POST"]
)
def technician_on_the_way(request_id):

    print("\n====================================")
    print("TECHNICIAN ON THE WAY")
    print("REQUEST ID :", request_id)
    print("SESSION :", dict(session))
    print("====================================")

    # -----------------------------------------------------
    # LOGIN CHECK
    # -----------------------------------------------------

    if "user_id" not in session:

        flash(
            "Please login first.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    # -----------------------------------------------------
    # TECHNICIAN ROLE CHECK
    # -----------------------------------------------------

    if session.get(
        "role",
        ""
    ).strip().lower() != "technician":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    connection = None
    cursor = None

    try:

        # =================================================
        # DATABASE
        # =================================================

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        # =================================================
        # GET LOGGED-IN TECHNICIAN
        # =================================================

        cursor.execute(
            """
            SELECT id
            FROM technicians
            WHERE user_id = %s
            LIMIT 1
            """,
            (
                session["user_id"],
            )
        )

        technician = cursor.fetchone()

        if not technician:

            flash(
                "Technician profile was not found.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_repair_requests"
                )
            )

        technician_id = technician["id"]

        print(
            "TECHNICIAN ID :",
            technician_id
        )

        # =================================================
        # GET REQUEST + CUSTOMER USER ID
        # =================================================
        # IMPORTANT:
        # repair_requests.customer_id = customers.id
        # customers.user_id = users.id
        #
        # So notification MUST go to customers.user_id.
        # =================================================

        cursor.execute(
            """
            SELECT
                r.id,
                r.customer_id,
                r.technician_id,
                r.service_type,
                r.status,
                r.service_progress,
                c.user_id AS customer_user_id
            FROM repair_requests r
            INNER JOIN customers c
                ON c.id = r.customer_id
            WHERE r.id = %s
              AND r.technician_id = %s
            LIMIT 1
            """,
            (
                request_id,
                technician_id
            )
        )

        repair_request = cursor.fetchone()

        # =================================================
        # REQUEST NOT FOUND
        # =================================================

        if not repair_request:

            flash(
                "This repair request is not assigned to you.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_repair_requests"
                )
            )

        print(
            "REPAIR REQUEST :",
            repair_request
        )

        # =================================================
        # ONLY HOME VISIT
        # =================================================

        service_type = str(
            repair_request.get("service_type") or ""
        ).strip().lower()

        if service_type != "home visit":

            flash(
                "On the Way is available only for Home Visit requests.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_repair_request_details",
                    request_id=request_id
                )
            )

        # =================================================
        # ONLY ACCEPTED REQUEST
        # =================================================

        request_status = str(
            repair_request.get("status") or ""
        ).strip().lower()

        if request_status != "accepted":

            flash(
                "Only an accepted Home Visit request can be marked On the Way.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_repair_request_details",
                    request_id=request_id
                )
            )

        # =================================================
        # CUSTOMER USER ID
        # =================================================

        customer_id = repair_request.get(
            "customer_id"
        )

        customer_user_id = repair_request.get(
            "customer_user_id"
        )

        print(
            "CUSTOMER ID :",
            customer_id
        )

        print(
            "CUSTOMER USER ID :",
            customer_user_id
        )

        if not customer_user_id:

            connection.rollback()

            print(
                "ON THE WAY ERROR: CUSTOMER USER ID NOT FOUND"
            )

            flash(
                "Customer account was not found.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_repair_request_details",
                    request_id=request_id
                )
            )

        # =================================================
        # CURRENT PROGRESS
        # =================================================

        current_progress = str(
            repair_request.get("service_progress") or ""
        ).strip().lower()

        print(
            "CURRENT PROGRESS :",
            current_progress
        )

        # =================================================
        # ALREADY ON THE WAY
        # =================================================
        # If progress is already On The Way, do NOT create
        # another notification.
        #
        # Just keep the request on the same page.
        # =================================================

        if current_progress == "on the way":

            print(
                "REQUEST IS ALREADY ON THE WAY"
            )

            flash(
                "This Home Visit request is already On the Way.",
                "info"
            )

            return redirect(
                url_for(
                    "technician_repair_request_details",
                    request_id=request_id
                )
            )

        # =================================================
        # ONLY WAITING CAN MOVE TO ON THE WAY
        # =================================================

        if current_progress not in (
            "",
            "waiting"
        ):

            flash(
                "This request is not ready for On the Way.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_repair_request_details",
                    request_id=request_id
                )
            )

        # =================================================
        # UPDATE REQUEST
        # =================================================

        cursor.execute(
            """
            UPDATE repair_requests
            SET service_progress = 'On the Way'
            WHERE id = %s
              AND technician_id = %s
              AND status = 'Accepted'
              AND (
                    service_progress IS NULL
                    OR LOWER(TRIM(service_progress)) = 'waiting'
                  )
            """,
            (
                request_id,
                technician_id
            )
        )

        if cursor.rowcount != 1:

            connection.rollback()

            flash(
                "Unable to update the repair progress.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_repair_request_details",
                    request_id=request_id
                )
            )

        # =================================================
        # CHECK CUSTOMER USER
        # =================================================

        cursor.execute(
            """
            SELECT
                id,
                role
            FROM users
            WHERE id = %s
            LIMIT 1
            """,
            (
                customer_user_id,
            )
        )

        customer_user = cursor.fetchone()

        if not customer_user:

            connection.rollback()

            print(
                "CUSTOMER USER NOT FOUND :",
                customer_user_id
            )

            flash(
                "Customer account was not found.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_repair_request_details",
                    request_id=request_id
                )
            )

        # =================================================
        # MAKE SURE USER IS CUSTOMER
        # =================================================

        if str(
            customer_user.get("role") or ""
        ).strip().lower() != "customer":

            connection.rollback()

            print(
                "INVALID CUSTOMER USER ROLE :",
                customer_user
            )

            flash(
                "Invalid customer account.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_repair_request_details",
                    request_id=request_id
                )
            )

        # =================================================
        # CHECK EXISTING NOTIFICATION
        # =================================================
        # This makes the system safe:
        # same customer + same request + same title
        # will not receive duplicate notifications.
        # =================================================

        cursor.execute(
            """
            SELECT id
            FROM notifications
            WHERE user_id = %s
              AND request_id = %s
              AND LOWER(TRIM(title)) = 'technician on the way'
            LIMIT 1
            """,
            (
                customer_user_id,
                request_id
            )
        )

        existing_notification = cursor.fetchone()

        # =================================================
        # CREATE CUSTOMER NOTIFICATION
        # =================================================

        if not existing_notification:

            cursor.execute(
                """
                INSERT INTO notifications
                (
                    user_id,
                    request_id,
                    title,
                    message,
                    is_read,
                    created_at
                )
                VALUES
                (
                    %s,
                    %s,
                    %s,
                    %s,
                    0,
                    NOW()
                )
                """,
                (
                    customer_user_id,
                    request_id,
                    "Technician On The Way",
                    "Your technician is now on the way to your location."
                )
            )

            print(
                "CUSTOMER NOTIFICATION CREATED"
            )

        else:

            print(
                "CUSTOMER NOTIFICATION ALREADY EXISTS"
            )

        # =================================================
        # COMMIT EVERYTHING
        # =================================================

        connection.commit()

        # =================================================
        # SUCCESS DEBUG
        # =================================================

        print("\n====================================")
        print("HOME VISIT ON THE WAY SUCCESS")
        print("REQUEST ID :", request_id)
        print("TECHNICIAN ID :", technician_id)
        print("CUSTOMER ID :", customer_id)
        print("CUSTOMER USER ID :", customer_user_id)
        print("PROGRESS : On the Way")
        print("NOTIFICATION : CUSTOMER")
        print("====================================")

        flash(
            "Customer has been notified that you are On the Way.",
            "success"
        )

        return redirect(
            url_for(
                "technician_repair_request_details",
                request_id=request_id
            )
        )

    # =====================================================
    # MYSQL ERROR
    # =====================================================

    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("ON THE WAY MYSQL ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to update the repair progress.",
            "error"
        )

        return redirect(
            url_for(
                "technician_repair_request_details",
                request_id=request_id
            )
        )

    # =====================================================
    # GENERAL ERROR
    # =====================================================

    except Exception as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("ON THE WAY ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to update the repair progress.",
            "error"
        )

        return redirect(
            url_for(
                "technician_repair_request_details",
                request_id=request_id
            )
        )

    # =====================================================
    # CLOSE DATABASE
    # =====================================================

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()
# =========================================================
# TECHNICIAN - HOME VISIT : ARRIVED
# =========================================================

@app.route(
    "/technician/repair-request/<int:request_id>/arrived",
    methods=["POST"]
)
def technician_arrived(request_id):

    print("\n====================================")
    print("TECHNICIAN ARRIVED")
    print("REQUEST ID :", request_id)
    print("SESSION :", dict(session))
    print("====================================")

    # -----------------------------------------------------
    # LOGIN CHECK
    # -----------------------------------------------------

    if "user_id" not in session:
        flash("Please login first.", "error")
        return redirect(url_for("login"))

    # -----------------------------------------------------
    # ROLE CHECK
    # -----------------------------------------------------

    if session.get("role", "").strip().lower() != "technician":
        session.clear()
        flash("Unauthorized access.", "error")
        return redirect(url_for("login"))

    connection = None
    cursor = None

    try:

        # -------------------------------------------------
        # DATABASE CONNECTION
        # -------------------------------------------------

        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        # -------------------------------------------------
        # GET LOGGED-IN TECHNICIAN
        # -------------------------------------------------

        cursor.execute(
            """
            SELECT id
            FROM technicians
            WHERE user_id = %s
            LIMIT 1
            """,
            (session["user_id"],)
        )

        technician = cursor.fetchone()

        if not technician:

            flash(
                "Technician profile was not found.",
                "error"
            )

            return redirect(
                url_for("technician_repair_requests")
            )

        technician_id = technician["id"]

        print("TECHNICIAN ID :", technician_id)

        # -------------------------------------------------
        # GET REPAIR REQUEST
        # -------------------------------------------------

        cursor.execute(
            """
            SELECT
                id,
                customer_id,
                technician_id,
                service_type,
                status,
                service_progress
            FROM repair_requests
            WHERE id = %s
              AND technician_id = %s
            LIMIT 1
            """,
            (
                request_id,
                technician_id
            )
        )

        repair_request = cursor.fetchone()

        if not repair_request:

            flash(
                "This repair request is not assigned to you.",
                "error"
            )

            return redirect(
                url_for("technician_repair_requests")
            )

        print("REPAIR REQUEST :", repair_request)

        # -------------------------------------------------
        # ONLY HOME VISIT
        # -------------------------------------------------

        service_type = str(
            repair_request.get("service_type") or ""
        ).strip().lower()

        if service_type != "home visit":

            flash(
                "Arrived is available only for Home Visit requests.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_repair_request_details",
                    request_id=request_id
                )
            )

        # -------------------------------------------------
        # MUST BE ACCEPTED
        # -------------------------------------------------

        status = str(
            repair_request.get("status") or ""
        ).strip().lower()

        if status != "accepted":

            flash(
                "This repair request is not ready for Arrived.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_repair_request_details",
                    request_id=request_id
                )
            )

        # -------------------------------------------------
        # MUST BE ON THE WAY
        # -------------------------------------------------

        progress = str(
            repair_request.get("service_progress") or ""
        ).strip().lower()

        if progress != "on the way":

            flash(
                "You must mark the request On the Way first.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_repair_request_details",
                    request_id=request_id
                )
            )

        # -------------------------------------------------
        # ARRIVED
        #
        # IMPORTANT:
        #
        # status = In Progress
        # service_progress = Arrived
        #
        # This moves the request from:
        #
        # ACCEPTED REPAIRS
        #
        # to:
        #
        # ACTIVE REPAIRS
        # -------------------------------------------------

        cursor.execute(
            """
            UPDATE repair_requests
            SET
                service_progress = 'Arrived'
            WHERE id = %s
              AND technician_id = %s
              AND LOWER(TRIM(status)) = 'accepted'
              AND LOWER(TRIM(COALESCE(service_progress, ''))) = 'on the way'
            """,
            (
                request_id,
                technician_id
            )
        )

        # -------------------------------------------------
        # CHECK UPDATE
        # -------------------------------------------------

        if cursor.rowcount == 0:

            connection.rollback()

            flash(
                "Unable to update the repair progress. "
                "The request may have already been updated.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_repair_request_details",
                    request_id=request_id
                )
            )

        # -------------------------------------------------
        # COMMIT
        # -------------------------------------------------

        connection.commit()

        print("\n====================================")
        print("ARRIVED UPDATE SUCCESS")
        print("REQUEST ID :", request_id)
        print("TECHNICIAN ID :", technician_id)
        print("CUSTOMER ID :",repair_request["customer_id"])
        print("NEW STATUS : Accepted")
        print("NEW PROGRESS : Device Received")
        print("====================================")

        # -------------------------------------------------
        # CUSTOMER USER ID
        # -------------------------------------------------

        customer_id = repair_request.get("customer_id")
        customer_user_id = None

        if customer_id:

            customer_user_id = get_customer_user_id(
                customer_id
            )

        # -------------------------------------------------
        # ARRIVED NOTIFICATION
        # -------------------------------------------------

        if customer_user_id:

            notification_result = create_notification(
                customer_user_id,
                "Technician Arrived",
                "Your technician has arrived at your location.",
                request_id
            )

            print(
                "ARRIVED NOTIFICATION RESULT :",
                notification_result
            )

            print(
                "ARRIVED NOTIFICATION SENT TO USER ID :",
                customer_user_id
            )

        else:

            print(
                "CUSTOMER USER ID NOT FOUND :",
                customer_id
            )

        # -------------------------------------------------
        # SUCCESS MESSAGE
        # -------------------------------------------------

        flash(
            "You have arrived. The customer has been notified.",
            "success"
        )

        # -------------------------------------------------
        # OPEN SAME REQUEST DETAILS
        # -------------------------------------------------

        return redirect(
            url_for(
                "technician_repair_request_details",
                request_id=request_id
            )
        )

    # -----------------------------------------------------
    # MYSQL ERROR
    # -----------------------------------------------------

    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("ARRIVED MYSQL ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to update the repair progress.",
            "error"
        )

        return redirect(
            url_for(
                "technician_repair_request_details",
                request_id=request_id
            )
        )

    # -----------------------------------------------------
    # GENERAL ERROR
    # -----------------------------------------------------

    except Exception as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("ARRIVED ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to update the repair progress.",
            "error"
        )

        return redirect(
            url_for(
                "technician_repair_request_details",
                request_id=request_id
            )
        )

    # -----------------------------------------------------
    # CLOSE DATABASE
    # -----------------------------------------------------

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()
# =========================================================
# TECHNICIAN - DECLINE REPAIR REQUEST
# =========================================================

@app.route(
    "/technician/repair-request/<int:request_id>/decline",
    methods=["POST"]
)
def decline_repair_request(request_id):

    print("\n====================================")
    print("DECLINE REPAIR REQUEST")
    print("REQUEST ID :", request_id)
    print("SESSION :", dict(session))
    print("====================================")

    # =====================================================
    # LOGIN CHECK
    # =====================================================

    if "user_id" not in session:

        flash(
            "Please login first.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    # =====================================================
    # TECHNICIAN ROLE CHECK
    # =====================================================

    if session.get(
        "role",
        ""
    ).strip().lower() != "technician":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    connection = None
    cursor = None

    try:

        # =================================================
        # DATABASE CONNECTION
        # =================================================

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        # =================================================
        # GET LOGGED-IN TECHNICIAN
        # =================================================

        cursor.execute(
            """
            SELECT
                id
            FROM technicians
            WHERE user_id = %s
            LIMIT 1
            """,
            (
                session["user_id"],
            )
        )

        technician = cursor.fetchone()

        print(
            "TECHNICIAN FOUND :",
            technician
        )

        if not technician:

            flash(
                "Technician profile not found.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_repair_requests"
                )
            )

        technician_id = technician["id"]

        print(
            "TECHNICIAN ID :",
            technician_id
        )

        # =================================================
        # GET REPAIR REQUEST
        # =================================================

        cursor.execute(
            """
            SELECT
                id,
                customer_id,
                technician_id,
                status
            FROM repair_requests
            WHERE id = %s
            LIMIT 1
            """,
            (
                request_id,
            )
        )

        repair_request = cursor.fetchone()

        print(
            "REPAIR REQUEST FOUND :",
            repair_request
        )

        # =================================================
        # REQUEST NOT FOUND
        # =================================================

        if not repair_request:

            flash(
                "Repair request was not found.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_repair_requests"
                )
            )

        # =================================================
        # ONLY PENDING REQUEST CAN BE DECLINED
        # =================================================

        if repair_request["status"] != "Pending":

            flash(
                "This repair request is no longer pending.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_repair_request_details",
                    request_id=request_id
                )
            )

        # =================================================
        # CUSTOMER ID
        # =================================================

        customer_id = repair_request.get(
            "customer_id"
        )

        print(
            "CUSTOMER ID :",
            customer_id
        )

        # =================================================
        # DECLINE REQUEST
        #
        # IMPORTANT:
        # Database ENUM has:
        # Pending
        # Accepted
        # In Progress
        # Completed
        # Cancelled
        #
        # Therefore we use "Cancelled"
        # instead of "Declined".
        # =================================================

        cursor.execute(
            """
            UPDATE repair_requests
            SET
                technician_id = %s,
                status = 'Cancelled'
            WHERE id = %s
            AND technician_id = %s
            AND status = 'Pending'
            """,
            (
                technician_id,
                request_id,
                technician_id
            )
        )

        connection.commit()

        print(
            "REPAIR REQUEST CANCELLED SUCCESSFULLY"
        )

        # =================================================
        # CUSTOMER NOTIFICATION
        # =================================================

        if customer_id:

            notification_result = create_notification(
                get_customer_user_id(customer_id),
                "Repair Request Declined",
                "Your repair request has been declined by the technician."
            )

            print(
                "CUSTOMER DECLINE NOTIFICATION RESULT :",
                notification_result
            )

            print(
                "CUSTOMER DECLINE NOTIFICATION SENT TO USER ID :",
                customer_id
            )

        else:

            print(
                "CUSTOMER ID NOT FOUND - NOTIFICATION NOT SENT"
            )

        # =================================================
        # SUCCESS MESSAGE
        # =================================================

        flash(
            "Repair request declined successfully.",
            "success"
        )

        return redirect(
            url_for(
                "technician_repair_requests"
            )
        )

    # =====================================================
    # MYSQL ERROR
    # =====================================================

    except mysql.connector.Error as error:

        if connection:

            connection.rollback()

        print("\n====================================")
        print("DECLINE REQUEST MYSQL ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to decline the repair request.",
            "error"
        )

        return redirect(
            url_for(
                "technician_repair_requests"
            )
        )

    # =====================================================
    # GENERAL ERROR
    # =====================================================

    except Exception as error:

        if connection:

            connection.rollback()

        print("\n====================================")
        print("DECLINE REQUEST ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to decline the repair request.",
            "error"
        )

        return redirect(
            url_for(
                "technician_repair_requests"
            )
        )

    # =====================================================
    # CLOSE DATABASE
    # =====================================================

    finally:

        if cursor:

            cursor.close()

        if connection:

            connection.close()
# =========================================================
# TECHNICIAN - START REPAIR REQUEST
# =========================================================

@app.route(
    "/technician/repair-request/<int:request_id>/start",
    methods=["POST"]
)
def start_repair_request(request_id):

    print("\n====================================")
    print("START REPAIR REQUEST")
    print("REQUEST ID :", request_id)
    print("SESSION :", dict(session))
    print("====================================")

    # =====================================================
    # LOGIN CHECK
    # =====================================================

    if "user_id" not in session:

        flash(
            "Please login first.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    # =====================================================
    # TECHNICIAN ROLE CHECK
    # =====================================================

    if str(
        session.get("role", "")
    ).strip().lower() != "technician":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    connection = None
    cursor = None

    try:

        # =================================================
        # DATABASE CONNECTION
        # =================================================

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        # =================================================
        # GET TECHNICIAN ID
        # =================================================

        cursor.execute(
            """
            SELECT id
            FROM technicians
            WHERE user_id = %s
            LIMIT 1
            """,
            (
                session["user_id"],
            )
        )

        technician = cursor.fetchone()

        if not technician:

            flash(
                "Technician profile not found.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_repair_requests"
                )
            )

        technician_id = technician["id"]

        # =================================================
        # GET REPAIR REQUEST
        # =================================================

        cursor.execute(
            """
            SELECT
                id,
                customer_id,
                technician_id,
                status,
                service_type,
                service_progress
            FROM repair_requests
            WHERE id = %s
            LIMIT 1
            """,
            (
                request_id,
            )
        )

        repair_request = cursor.fetchone()

        if not repair_request:

            flash(
                "Repair request was not found.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_repair_requests"
                )
            )

        # =================================================
        # TECHNICIAN OWNERSHIP
        # =================================================

        if repair_request["technician_id"] != technician_id:

            flash(
                "You are not assigned to this repair request.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_repair_requests"
                )
            )

        # =================================================
        # NORMALIZE VALUES
        # =================================================

        current_status = str(
            repair_request["status"] or ""
        ).strip().lower()

        service_type = str(
            repair_request["service_type"] or ""
        ).strip().lower()

        service_progress = str(
            repair_request["service_progress"] or ""
        ).strip().lower()

        print("\n====================================")
        print("START VALIDATION")
        print("STATUS   :", current_status)
        print("TYPE     :", service_type)
        print("PROGRESS :", service_progress)
        print("====================================")

        # =================================================
        # HOME VISIT
        # =================================================
        #
        # Home Visit can start ONLY after Arrived.
        #
        # Accepted + Arrived
        #        ↓
        # Start Repair
        #        ↓
        # In Progress
        #
        # =================================================

        if service_type == "home visit":

            if not (
                current_status == "accepted"
                and service_progress == "arrived"
            ):

                flash(
                    "Home Visit repair can start only after the technician has arrived.",
                    "error"
                )

                return redirect(
                    url_for(
                        "technician_active_repairs"
                    )
                )

        # =================================================
        # DROP-OFF
        # =================================================

        elif service_type == "drop-off":

            if current_status != "accepted":

                flash(
                    "Only an accepted Drop-off repair can be started.",
                    "error"
                )

                return redirect(
                    url_for(
                        "technician_repair_request_details",
                        request_id=request_id
                    )
                )

        # =================================================
        # OTHER SERVICE TYPES
        # =================================================

        else:

            if current_status != "accepted":

                flash(
                    "Only an accepted repair request can be started.",
                    "error"
                )

                return redirect(
                    url_for(
                        "technician_repair_request_details",
                        request_id=request_id
                    )
                )

        # =================================================
        # START REPAIR
        # =================================================

        cursor.execute(
            """
            UPDATE repair_requests
            SET
                status = 'In Progress',
                service_progress = 'In Progress'
            WHERE id = %s
              AND technician_id = %s
              AND LOWER(TRIM(status)) = 'accepted'
            """,
            (
                request_id,
                technician_id
            )
        )

        if cursor.rowcount == 0:

            connection.rollback()

            flash(
                "Unable to start the repair request.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_active_repairs"
                )
            )

        connection.commit()

        print("\n====================================")
        print("REPAIR REQUEST STARTED SUCCESSFULLY")
        print("REQUEST ID :", request_id)
        print("TECHNICIAN ID :", technician_id)
        print("CUSTOMER ID :", repair_request["customer_id"])
        print("====================================")

        # =================================================
        # CUSTOMER NOTIFICATION
        # =================================================

        customer_id = repair_request["customer_id"]

        try:

            notification_result = (
                ensure_customer_repair_notifications(
                    customer_id=customer_id,
                    repair_id=request_id,
                    repair_status="In Progress"
                )
            )

            print(
                "CUSTOMER START NOTIFICATION RESULT :",
                notification_result
            )

        except Exception as notification_error:

            print(
                "CUSTOMER NOTIFICATION ERROR :",
                notification_error
            )

        # =================================================
        # SUCCESS
        # =================================================
        #
        # IMPORTANT:
        # DO NOT REDIRECT TO DETAILS PAGE.
        #
        # After Start Repair:
        #
        # Active Repairs
        #       ↓
        # In Progress
        #       ↓
        # Complete Repair
        #
        # =================================================

        flash(
            "Repair started successfully.",
            "success"
        )

        return redirect(
            url_for(
                "technician_active_repairs"
            )
        )

    # =====================================================
    # MYSQL ERROR
    # =====================================================

    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("START REQUEST MYSQL ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to start the repair request.",
            "error"
        )

        return redirect(
            url_for(
                "technician_active_repairs"
            )
        )

    # =====================================================
    # GENERAL ERROR
    # =====================================================

    except Exception as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("START REQUEST ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to start the repair request.",
            "error"
        )

        return redirect(
            url_for(
                "technician_active_repairs"
            )
        )

    # =====================================================
    # CLOSE DATABASE
    # =====================================================

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()


# =========================================================
# TECHNICIAN - COMPLETE REPAIR REQUEST
# =========================================================

@app.route(
    "/technician/repair-request/<int:request_id>/complete",
    methods=["POST"]
)
def complete_repair_request(request_id):

    print("\n====================================")
    print("COMPLETE REPAIR REQUEST")
    print("REQUEST ID :", request_id)
    print("SESSION :", dict(session))
    print("====================================")

    # =====================================================
    # LOGIN CHECK
    # =====================================================

    if "user_id" not in session:

        flash(
            "Please login first.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    # =====================================================
    # TECHNICIAN ROLE CHECK
    # =====================================================

    if session.get(
        "role",
        ""
    ).strip().lower() != "technician":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    connection = None
    cursor = None

    try:

        # =================================================
        # DATABASE CONNECTION
        # =================================================

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        # =================================================
        # GET TECHNICIAN ID
        # =================================================

        cursor.execute(
            """
            SELECT
                id
            FROM technicians
            WHERE user_id = %s
            LIMIT 1
            """,
            (
                session["user_id"],
            )
        )

        technician = cursor.fetchone()

        print(
            "TECHNICIAN FOUND :",
            technician
        )

        if not technician:

            flash(
                "Technician profile not found.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_repair_requests"
                )
            )

        technician_id = technician["id"]

        print(
            "TECHNICIAN ID :",
            technician_id
        )

        # =================================================
        # GET REPAIR REQUEST
        # =================================================

        cursor.execute(
            """
            SELECT
                id,
                customer_id,
                technician_id,
                status
            FROM repair_requests
            WHERE id = %s
            LIMIT 1
            """,
            (
                request_id,
            )
        )

        repair_request = cursor.fetchone()

        print(
            "REPAIR REQUEST FOUND :",
            repair_request
        )

        if not repair_request:

            flash(
                "Repair request was not found.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_repair_requests"
                )
            )

        # =================================================
        # TECHNICIAN OWNERSHIP CHECK
        # =================================================

        if repair_request["technician_id"] != technician_id:

            flash(
                "You are not assigned to this repair request.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_repair_requests"
                )
            )

        # =================================================
        # CUSTOMER ID
        # =================================================

        customer_id = repair_request["customer_id"]

        print(
            "CUSTOMER ID :",
            customer_id
        )

        # =================================================
        # CURRENT STATUS
        # =================================================

        current_status = str(
            repair_request["status"]
        ).strip().lower()

        # =================================================
        # ONLY IN PROGRESS CAN BE COMPLETED
        # =================================================

        if current_status != "in progress":

            flash(
                "Only an in-progress repair can be completed.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_repair_request_details",
                    request_id=request_id
                )
            )

        # =================================================
        # COMPLETE REPAIR
        # =================================================

        cursor.execute(
            """
            UPDATE repair_requests
            SET status = 'Completed'
            WHERE id = %s
              AND technician_id = %s
              AND LOWER(TRIM(status)) = 'in progress'
            """,
            (
                request_id,
                technician_id
            )
        )

        # =================================================
        # CHECK UPDATE
        # =================================================

        if cursor.rowcount == 0:

            connection.rollback()

            flash(
                "Unable to complete the repair request.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_repair_request_details",
                    request_id=request_id
                )
            )

        # =================================================
        # SAVE COMPLETED STATUS
        # =================================================

        connection.commit()

        customer_id = repair_request["customer_id"]

        print("\n====================================")
        print("CREATING CUSTOMER COMPLETION NOTIFICATIONS")
        print("CUSTOMER ID :", customer_id)
        print("REQUEST ID :", request_id)
        print("TECHNICIAN ID :", technician_id)
        print("====================================")

        notification_result = (
            ensure_customer_repair_notifications(
                customer_id=customer_id,
                repair_id=request_id,
                repair_status="Completed"
            )
       )

        print(
            "CUSTOMER COMPLETION NOTIFICATION RESULT :",
            notification_result
        )

        # =====================================================
        # SUCCESS
        # =====================================================

        flash(
            "Repair request completed successfully.",
            "success"
        )

        return redirect(
            url_for(
                "technician_completed_repairs"
            )
        )

        print("\n====================================")
        print("REPAIR COMPLETED SUCCESSFULLY")
        print("REQUEST ID :", request_id)
        print("TECHNICIAN ID :", technician_id)
        print("CUSTOMER ID :", customer_id)
        print("====================================")

        # =================================================
        # CUSTOMER NOTIFICATIONS
        # =================================================

        if customer_id:

            # =================================================
            # REPAIR COMPLETED
            # =================================================

                print("\n====================================")
                print("CREATING REPAIR COMPLETED NOTIFICATION")
                print("CUSTOMER ID :", customer_id)
                print("REQUEST ID :", request_id)
                print("====================================")

                completed_notification = create_notification(
                    get_customer_user_id(customer_id),
                    "Repair Completed",
                    "Your repair request has been completed by the technician.",
                    request_id
                )

                if completed_notification:

                    print(
                        "SUCCESS: REPAIR COMPLETED NOTIFICATION CREATED"
                    )

                else:

                    print(
                        "ERROR: REPAIR COMPLETED NOTIFICATION WAS NOT CREATED"
                    )


                # =================================================
                # REVIEW PENDING
                # =================================================

                print("\n====================================")
                print("CREATING REVIEW PENDING NOTIFICATION")
                print("CUSTOMER ID :", customer_id)
                print("REQUEST ID :", request_id)
                print("====================================")

                review_pending_notification = create_notification(
                    get_customer_user_id(customer_id),
                    "Review Pending",
                    "Your repair has been completed. Please share your service review and rating for this repair.",
                    request_id
                )

                if review_pending_notification:

                    print(
                        "SUCCESS: REVIEW PENDING NOTIFICATION CREATED"
                    )

                else:

                    print(
                        "ERROR: REVIEW PENDING NOTIFICATION WAS NOT CREATED"
                    )

        

        else:

            print(
                "ERROR: CUSTOMER ID IS NULL"
            )

        # =================================================
        # SUCCESS
        # =================================================

        flash(
            "Repair request completed successfully.",
            "success"
        )

        return redirect(
            url_for(
                "technician_repair_request_details",
                request_id=request_id
            )
        )

    # =====================================================
    # MYSQL ERROR
    # =====================================================

    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("COMPLETE REQUEST MYSQL ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to complete the repair request.",
            "error"
        )

        return redirect(
            url_for(
                "technician_repair_requests"
            )
        )

    # =====================================================
    # GENERAL ERROR
    # =====================================================

    except Exception as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("COMPLETE REQUEST ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to complete the repair request.",
            "error"
        )

        return redirect(
            url_for(
                "technician_repair_requests"
            )
        )

    # =====================================================
    # CLOSE DATABASE
    # =====================================================

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()

# =========================================================
# TECHNICIAN - COMPLETED REPAIRS
# =========================================================

@app.route(
    "/technician/completed-repairs",
    methods=["GET"]
)
def technician_completed_repairs():

    print("\n====================================")
    print("TECHNICIAN COMPLETED REPAIRS OPEN")
    print("SESSION :", dict(session))
    print("====================================")

    # =====================================================
    # LOGIN CHECK
    # =====================================================

    if "user_id" not in session:

        flash(
            "Please login first.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    # =====================================================
    # TECHNICIAN ROLE CHECK
    # =====================================================

    if session.get(
        "role",
        ""
    ).strip().lower() != "technician":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    connection = None
    cursor = None

    try:

        # =================================================
        # DATABASE CONNECTION
        # =================================================

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        # =================================================
        # GET TECHNICIAN ID
        # =================================================

        cursor.execute(
            """
            SELECT
                id
            FROM technicians
            WHERE user_id = %s
            LIMIT 1
            """,
            (
                session["user_id"],
            )
        )

        technician = cursor.fetchone()

        print(
            "TECHNICIAN DATA :",
            technician
        )

        # =================================================
        # TECHNICIAN NOT FOUND
        # =================================================

        if not technician:

            flash(
                "Technician profile was not found.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_dashboard"
                )
            )

        technician_id = technician["id"]

        print(
            "TECHNICIAN ID :",
            technician_id
        )

        # =================================================
        # GET COMPLETED REPAIRS
        # =================================================

        cursor.execute(
            """
            SELECT
                rr.id,
                rr.customer_id,
                rr.device_id,
                rr.technician_id,
                rr.service_name,
                rr.problem_description,
                rr.preferred_date,
                rr.preferred_time,
                rr.service_address,
                rr.city,
                rr.pincode,
                rr.status,
                rr.requested_at,

                u.full_name AS customer_name,
                u.email AS customer_email,
                u.phone AS customer_phone,

                d.device_type,
                d.brand,
                d.model,
                d.serial_number

            FROM repair_requests rr

            LEFT JOIN customers c
                ON rr.customer_id = c.id
            LEFT JOIN users u
                ON c.user_id = u.id

            LEFT JOIN devices d
                ON rr.device_id = d.id

            WHERE
                rr.technician_id = %s
                AND LOWER(TRIM(rr.status)) = 'completed'

            ORDER BY
                rr.requested_at DESC
            """,
            (
                technician_id,
            )
        )

        completed_repairs = cursor.fetchall()

        completed_count = len(
            completed_repairs
        )

        # =================================================
        # DEBUG
        # =================================================

        print(
            "\n===================================="
        )

        print(
            "COMPLETED REPAIRS DATA"
        )

        print(
            "LOGGED USER ID :",
            session["user_id"]
        )

        print(
            "TECHNICIAN ID :",
            technician_id
        )

        print(
            "COMPLETED COUNT :",
            completed_count
        )

        for repair in completed_repairs:

            print(
                "REQUEST ID :",
                repair["id"],
                "| SERVICE :",
                repair["service_name"],
                "| STATUS :",
                repair["status"],
                "| TECHNICIAN ID :",
                repair["technician_id"]
            )

        print(
            "===================================="
        )

        # =================================================
        # OPEN COMPLETED REPAIRS PAGE
        # =================================================

        return render_template(
            "technician_completed_repairs.html",

            completed_repairs=completed_repairs,

            completed_count=completed_count,

            full_name=session.get(
                "full_name",
                "Technician"
            ),

            email=session.get(
                "email",
                ""
            ),

            technician=technician,

            technician_id=technician_id
        )

    # =====================================================
    # MYSQL ERROR
    # =====================================================

    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print(
            "\n===================================="
        )

        print(
            "TECHNICIAN COMPLETED REPAIRS MYSQL ERROR"
        )

        print(
            error
        )

        print(
            "===================================="
        )

        flash(
            "Unable to load completed repairs.",
            "error"
        )

        return redirect(
            url_for(
                "technician_dashboard"
            )
        )

    # =====================================================
    # GENERAL ERROR
    # =====================================================

    except Exception as error:

        if connection:
            connection.rollback()

        print(
            "\n===================================="
        )

        print(
            "TECHNICIAN COMPLETED REPAIRS ERROR"
        )

        print(
            error
        )

        print(
            "===================================="
        )

        flash(
            "Unable to load completed repairs.",
            "error"
        )

        return redirect(
            url_for(
                "technician_dashboard"
            )
        )

    # =====================================================
    # CLOSE DATABASE
    # =====================================================

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()

# =========================================================
# TECHNICIAN - COMPLETE REPAIR
# =========================================================

@app.route(
    "/technician/repair-request/<int:request_id>/complete",
    methods=["POST"]
)
def technician_complete_repair(request_id):

    print("\n====================================")
    print("TECHNICIAN COMPLETE REPAIR")
    print("REQUEST ID :", request_id)
    print("====================================")

    if "user_id" not in session:

        flash(
            "Please login first.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    if session.get(
        "role",
        ""
    ).strip().lower() != "technician":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    connection = None
    cursor = None

    try:

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        # =================================================
        # GET TECHNICIAN
        # =================================================

        cursor.execute(
            """
            SELECT id
            FROM technicians
            WHERE user_id = %s
            LIMIT 1
            """,
            (
                session["user_id"],
            )
        )

        technician = cursor.fetchone()

        if not technician:

            flash(
                "Technician profile was not found.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_dashboard"
                )
            )

        technician_id = technician["id"]

        # =================================================
        # GET REPAIR
        # =================================================

        cursor.execute(
            """
            SELECT
                id,
                customer_id,
                status
            FROM repair_requests
            WHERE id = %s
              AND technician_id = %s
            LIMIT 1
            """,
            (
                request_id,
                technician_id
            )
        )

        repair = cursor.fetchone()

        if not repair:

            flash(
                "Repair request not found.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_active_repairs"
                )
            )

        current_status = str(
            repair["status"] or ""
        ).strip().lower()

        # =================================================
        # ONLY IN PROGRESS CAN BE COMPLETED
        # =================================================

        if current_status != "in progress":

            flash(
                "Only an In Progress repair can be completed.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_active_repairs"
                )
            )

        # =================================================
        # COMPLETE
        # =================================================

        cursor.execute(
            """
            UPDATE repair_requests
            SET status = 'Completed'
            WHERE id = %s
              AND technician_id = %s
              AND LOWER(TRIM(COALESCE(status, ''))) = 'in progress'
            """,
            (
                request_id,
                technician_id
            )
        )

        if cursor.rowcount == 0:

            connection.rollback()

            flash(
                "Unable to complete the repair.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_active_repairs"
                )
            )

        connection.commit()

        print("\n====================================")
        print("REPAIR COMPLETED SUCCESSFULLY")
        print("REQUEST ID :", request_id)
        print("TECHNICIAN ID :", technician_id)
        print("====================================")

        flash(
            "Repair completed successfully!",
            "success"
        )

        return redirect(
            url_for(
                "technician_completed_repairs"
            )
        )

    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print(
            "COMPLETE REPAIR MYSQL ERROR:",
            error
        )

        flash(
            "Unable to complete the repair.",
            "error"
        )

        return redirect(
            url_for(
                "technician_active_repairs"
            )
        )

    except Exception as error:

        if connection:
            connection.rollback()

        print(
            "COMPLETE REPAIR ERROR:",
            error
        )

        flash(
            "Something went wrong while completing the repair.",
            "error"
        )

        return redirect(
            url_for(
                "technician_active_repairs"
            )
        )

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()

# =========================================================
# TECHNICIAN - PAYMENT RECEIPTS
# =========================================================

@app.route(
    "/technician/payment-receipts",
    methods=["GET"]
)
def technician_payment_receipts():

    print("\n====================================")
    print("TECHNICIAN PAYMENT RECEIPTS OPEN")
    print("SESSION :", dict(session))
    print("====================================")

    # -----------------------------------------------------
    # LOGIN CHECK
    # -----------------------------------------------------

    if "user_id" not in session:

        flash(
            "Please login to view payment receipts.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    # -----------------------------------------------------
    # TECHNICIAN ROLE CHECK
    # -----------------------------------------------------

    if session.get(
        "role",
        ""
    ).strip().lower() != "technician":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    connection = None
    cursor = None

    try:

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        # -------------------------------------------------
        # GET ACTUAL TECHNICIAN ID
        # -------------------------------------------------

        cursor.execute(
            """
            SELECT id
            FROM technicians
            WHERE user_id = %s
            LIMIT 1
            """,
            (
                session["user_id"],
            )
        )

        technician = cursor.fetchone()

        if not technician:

            flash(
                "Technician profile not found.",
                "error"
            )

            return redirect(
                url_for("technician_dashboard")
            )

        technician_id = technician["id"]

        # -------------------------------------------------
        # GET COMPLETED REPAIR REQUESTS
        #
        # ALSO GET PAYMENT RECEIPT INFORMATION
        #
        # REVIEW IS NOT REQUIRED
        # -------------------------------------------------

        cursor.execute(
            """
            SELECT

                rr.id,
                rr.customer_id,
                rr.device_id,
                rr.service_name,
                rr.service_type,
                rr.status,
                rr.preferred_date,
                rr.preferred_time,

                u.full_name AS customer_name,
                u.email AS customer_email,

                d.device_type,
                d.brand,
                d.model,

                pr.id AS payment_receipt_id,
                pr.amount AS payment_amount,
                pr.payment_method,
                pr.payment_date,
                pr.payment_time,
                pr.receipt_status,
                pr.created_at AS receipt_created_at

            FROM repair_requests rr

            INNER JOIN customers c
                ON c.id = rr.customer_id
            
            INNER JOIN users u
                ON u.id = c.user_id

            LEFT JOIN devices d
                ON d.id = rr.device_id

            LEFT JOIN payment_receipts pr
                ON pr.repair_request_id = rr.id

            WHERE rr.technician_id = %s

              AND LOWER(
                    TRIM(
                        COALESCE(
                            rr.status,
                            ''
                        )
                    )
                  ) = 'completed'

            ORDER BY
                rr.id DESC
            """,
            (
                technician_id,
            )
        )

        payment_receipt_requests = cursor.fetchall()

        # -------------------------------------------------
        # DEBUG INFORMATION
        # -------------------------------------------------

        print("\n====================================")
        print("PAYMENT RECEIPT REQUESTS")
        print("TECHNICIAN ID :", technician_id)
        print(
            "TOTAL COMPLETED REQUESTS :",
            len(payment_receipt_requests)
        )

        for repair in payment_receipt_requests:

            print(
                "REQUEST :",
                repair["id"],
                "| RECEIPT ID :",
                repair["payment_receipt_id"],
                "| RECEIPT STATUS :",
                repair["receipt_status"]
            )

        print("====================================")

        # -------------------------------------------------
        # RENDER PAGE
        # -------------------------------------------------

        return render_template(
            "technician_payment_receipts.html",
            payment_receipt_requests=payment_receipt_requests
        )

    # -----------------------------------------------------
    # MYSQL ERROR
    # -----------------------------------------------------

    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print(
            "\n===================================="
        )

        print(
            "TECHNICIAN PAYMENT RECEIPTS MYSQL ERROR"
        )

        print(
            error
        )

        print(
            "===================================="
        )

        flash(
            "Unable to load payment receipts.",
            "error"
        )

        return redirect(
            url_for(
                "technician_dashboard"
            )
        )

    # -----------------------------------------------------
    # GENERAL ERROR
    # -----------------------------------------------------

    except Exception as error:

        if connection:
            connection.rollback()

        print(
            "\n===================================="
        )

        print(
            "TECHNICIAN PAYMENT RECEIPTS ERROR"
        )

        print(
            error
        )

        print(
            "===================================="
        )

        flash(
            "Unable to load payment receipts.",
            "error"
        )

        return redirect(
            url_for(
                "technician_dashboard"
            )
        )

    # -----------------------------------------------------
    # CLOSE DATABASE
    # -----------------------------------------------------

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()

# =========================================================
# TECHNICIAN - CREATE PAYMENT RECEIPT
# =========================================================

@app.route(
    "/technician/payment-receipt/create/<int:request_id>",
    methods=["GET", "POST"]
)
def technician_create_payment_receipt(request_id):

    print("\n====================================")
    print("TECHNICIAN CREATE PAYMENT RECEIPT")
    print("REQUEST ID :", request_id)
    print("SESSION    :", dict(session))
    print("====================================")

    # -----------------------------------------------------
    # LOGIN CHECK
    # -----------------------------------------------------

    if "user_id" not in session:

        flash(
            "Please login to create a payment receipt.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    # -----------------------------------------------------
    # TECHNICIAN ROLE CHECK
    # -----------------------------------------------------

    if session.get("role", "").strip().lower() != "technician":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    connection = None
    cursor = None

    try:

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        # -------------------------------------------------
        # GET ACTUAL TECHNICIAN ID
        # -------------------------------------------------

        cursor.execute(
            """
            SELECT id
            FROM technicians
            WHERE user_id = %s
            LIMIT 1
            """,
            (
                session["user_id"],
            )
        )

        technician = cursor.fetchone()

        if not technician:

            flash(
                "Technician profile not found.",
                "error"
            )

            return redirect(
                url_for("technician_dashboard")
            )

        technician_id = technician["id"]

        # -------------------------------------------------
        # GET COMPLETED REQUEST
        #
        # IMPORTANT:
        # Only this technician's completed request
        # can be opened.
        # -------------------------------------------------

        cursor.execute(
            """
            SELECT
                rr.id,
                rr.customer_id,
                rr.device_id,
                rr.service_name,
                rr.service_type,
                rr.status,
                rr.preferred_date,
                rr.preferred_time,

                c.user_id AS customer_user_id,

                u.full_name AS customer_name,
                u.email AS customer_email,

                d.device_type,
                d.brand,
                d.model,
                d.serial_number

            FROM repair_requests rr

            INNER JOIN customers c
                ON c.id = rr.customer_id
            
            INNER JOIN users u
                ON u.id = c.user_id

            LEFT JOIN devices d
                ON d.id = rr.device_id

            WHERE rr.id = %s
              AND rr.technician_id = %s
              AND LOWER(
                    TRIM(
                        COALESCE(rr.status, '')
                    )
                  ) = 'completed'

            LIMIT 1
            """,
            (
                request_id,
                technician_id
            )
        )

        repair = cursor.fetchone()

        if not repair:

            flash(
                "Completed repair request not found.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_payment_receipts"
                )
            )

        # -------------------------------------------------
        # CHECK WHETHER RECEIPT ALREADY EXISTS
        # -------------------------------------------------

        cursor.execute(
            """
            SELECT
                id,
                amount,
                payment_method,
                payment_date,
                payment_time,
                receipt_status,
                created_at

            FROM payment_receipts

            WHERE repair_request_id = %s

            LIMIT 1
            """,
            (
                request_id,
            )
        )

        existing_receipt = cursor.fetchone()

        # -------------------------------------------------
        # POST - CREATE RECEIPT
        # -------------------------------------------------

        if request.method == "POST":

            amount = (
                request.form.get(
                    "amount",
                    ""
                ).strip()
            )

            payment_method = (
                request.form.get(
                    "payment_method",
                    ""
                ).strip()
            )

            payment_date = (
                request.form.get(
                    "payment_date",
                    ""
                ).strip()
            )

            payment_time = (
                request.form.get(
                    "payment_time",
                    ""
                ).strip()
            )

            # ---------------------------------------------
            # BASIC VALIDATION
            # ---------------------------------------------

            if not amount:

                flash(
                    "Please enter the payment amount.",
                    "error"
                )

                return render_template(
                    "technician_create_payment_receipt.html",
                    repair=repair,
                    existing_receipt=existing_receipt
                )

            if not payment_method:

                flash(
                    "Please select the payment method.",
                    "error"
                )

                return render_template(
                    "technician_create_payment_receipt.html",
                    repair=repair,
                    existing_receipt=existing_receipt
                )

            if not payment_date:

                flash(
                    "Please select the payment date.",
                    "error"
                )

                return render_template(
                    "technician_create_payment_receipt.html",
                    repair=repair,
                    existing_receipt=existing_receipt
                )

            if not payment_time:

                flash(
                    "Please select the payment time.",
                    "error"
                )

                return render_template(
                    "technician_create_payment_receipt.html",
                    repair=repair,
                    existing_receipt=existing_receipt
                )

            # ---------------------------------------------
            # PREVENT DUPLICATE RECEIPT
            # ---------------------------------------------

            if existing_receipt:

                flash(
                    "Payment receipt has already been created for this repair.",
                    "error"
                )

                return redirect(
                    url_for(
                        "technician_payment_receipts"
                    )
                )

            # ---------------------------------------------
            # INSERT PAYMENT RECEIPT
            # ---------------------------------------------

            cursor.execute(
                """
                INSERT INTO payment_receipts
                (
                    repair_request_id,
                    customer_id,
                    technician_id,
                    amount,
                    payment_method,
                    payment_date,
                    payment_time,
                    receipt_status
                )
                VALUES
                (
                    %s,
                    %s,
                    %s,
                    %s,
                    %s,
                    %s,
                    %s,
                    %s
                )
                """,
                (
                    request_id,
                    repair["customer_id"],
                    technician_id,
                    amount,
                    payment_method,
                    payment_date,
                    payment_time,
                    "Sent"
                )
            )

            # ---------------------------------------------
            # CREATE CUSTOMER PAYMENT RECEIPT NOTIFICATION
            # ---------------------------------------------
            
            payment_receipt_id = cursor.lastrowid

            cursor.execute(
                """
                INSERT INTO notifications
                (
                    user_id,
                    request_id,
                    title,
                    message,
                    is_read,
                    created_at
                )
                VALUES
                (
                    %s,
                    %s,
                    %s,
                    %s,
                    0,
                    NOW()
                )
                """,
                (
                    repair["customer_user_id"],
                    request_id,
                    "Payment Receipt Received",
                    (
                        f"Payment receipt has been generated for your completed repair.\n\n "
                        f"Receipt ID: #{payment_receipt_id}.\n "
                        f"Amount: ₹{amount}. "
                        f"Payment Method: {payment_method}.\n "
                        f"Payment Date: {payment_date}.\n "
                        f"Payment Time: {payment_time}.\n"
                        f"Please check your payment receipt details."
                    )
                )
            )

            connection.commit()

            print(
                "\nPAYMENT RECEIPT CREATED"
            )

            print(
                "REQUEST ID    :",
                request_id
            )

            print(
                "TECHNICIAN ID :",
                technician_id
            )

            print(
                "CUSTOMER ID   :",
                repair["customer_id"]
            )

            print(
                "AMOUNT        :",
                amount
            )

            print(
                "METHOD        :",
                payment_method
            )

            print(
                "STATUS        : Sent"
            )

            print(
                "====================================\n"
            )

            flash(
                "Payment receipt created successfully.",
                "success"
            )

            return redirect(
                url_for(
                    "technician_payment_receipts"
                )
            )

        # -------------------------------------------------
        # GET - OPEN CREATE PAGE
        # -------------------------------------------------

        return render_template(
            "technician_create_payment_receipt.html",
            repair=repair,
            existing_receipt=existing_receipt
        )

    # =====================================================
    # MYSQL ERROR
    # =====================================================

    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print(
            "\n===================================="
        )

        print(
            "CREATE PAYMENT RECEIPT MYSQL ERROR"
        )

        print(
            error
        )

        print(
            "===================================="
        )

        flash(
            "Unable to create payment receipt.",
            "error"
        )

        return redirect(
            url_for(
                "technician_payment_receipts"
            )
        )

    # =====================================================
    # GENERAL ERROR
    # =====================================================

    except Exception as error:

        if connection:
            connection.rollback()

        print(
            "\n===================================="
        )

        print(
            "CREATE PAYMENT RECEIPT ERROR"
        )

        print(
            error
        )

        print(
            "===================================="
        )

        flash(
            "Unable to create payment receipt.",
            "error"
        )

        return redirect(
            url_for(
                "technician_payment_receipts"
            )
        )

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()

@app.route("/technician/cancelled-repairs", methods=["GET"])
def technician_cancelled_repairs():

    # Login check
    if "user_id" not in session:
        return redirect(url_for("login"))

    # Technician role check
    if session.get("role") != "technician":
        return redirect(url_for("login"))

    conn = None
    cursor = None

    try:
        conn = get_db_connection()

        print("====================================")
        cursor = conn.cursor(dictionary=True)

        # Get logged-in technician ID
        cursor.execute("""
            SELECT id
            FROM technicians
            WHERE user_id = %s
            LIMIT 1
        """, (session["user_id"],))

        technician = cursor.fetchone()

        if not technician:
            return "Technician profile not found", 404

        technician_id = technician["id"]

        # Get only cancelled repairs belonging to this technician
        cursor.execute("""
            SELECT
                rr.id,
                rr.customer_id,
                rr.device_id,
                rr.technician_id,
                rr.service_name,
                rr.problem_description,
                rr.preferred_date,
                rr.preferred_time,
                rr.service_address,
                rr.city,
                rr.pincode,
                rr.status,
                rr.requested_at,

                u.full_name AS customer_name,
                u.email AS customer_email,
                u.phone AS customer_phone,

                d.device_type,
                d.brand,
                d.model,
                d.serial_number

            FROM repair_requests rr

            LEFT JOIN users u
                ON rr.customer_id = u.id

            LEFT JOIN devices d
                ON rr.device_id = d.id

            WHERE rr.technician_id = %s
              AND LOWER(TRIM(rr.status)) = 'cancelled'

            ORDER BY rr.requested_at DESC
        """, (technician_id,))

        cancelled_repairs = cursor.fetchall()

        print("\n========================================")
        print("TECHNICIAN CANCELLED REPAIRS OPEN")
        print("LOGGED USER ID :", session["user_id"])
        print("TECHNICIAN ID   :", technician_id)
        print("CANCELLED COUNT :", len(cancelled_repairs))

        for repair in cancelled_repairs:
            print(
                "REQUEST ID :", repair["id"],
                "| SERVICE :", repair["service_name"],
                "| STATUS :", repair["status"],
                "| TECHNICIAN ID :", repair["technician_id"]
            )

        print("========================================\n")

        return render_template(
            "technician_cancelled_repairs.html",
            cancelled_repairs=cancelled_repairs,
            cancelled_count=len(cancelled_repairs),
            full_name=session.get("full_name", "Technician"),
            email=session.get("email", ""),
            technician=technician,
            technician_id=technician_id
        )

    except Exception as e:

        print("CANCELLED REPAIRS ERROR :", e)

        return f"Error loading cancelled repairs: {e}", 500

    finally:

        if cursor:
            cursor.close()

        if conn:
            conn.close()

# =========================================================
# TECHNICIAN MY SERVICES
# =========================================================

@app.route("/technician/my-services", methods=["GET"])
def technician_my_services():

    # =====================================================
    # LOGIN CHECK
    # =====================================================

    if "user_id" not in session:
        flash("Please login first.", "error")
        return redirect(url_for("login"))

    # =====================================================
    # TECHNICIAN ROLE CHECK
    # =====================================================

    if session.get("role", "").strip().lower() != "technician":

        session.clear()

        flash("Unauthorized access.", "error")

        return redirect(url_for("login"))

    user_id = session.get("user_id")

    connection = None
    cursor = None

    try:

        # =================================================
        # DATABASE CONNECTION
        # =================================================

        connection = get_db_connection()

        cursor = connection.cursor(dictionary=True)

        # =================================================
        # GET ACTUAL TECHNICIAN ID
        # =================================================

        cursor.execute(
            """
            SELECT
                t.id AS technician_id
            FROM technicians t
            INNER JOIN users u
                ON t.user_id = u.id
            WHERE u.id = %s
              AND LOWER(TRIM(u.role)) = 'technician'
            LIMIT 1
            """,
            (user_id,)
        )

        technician = cursor.fetchone()

        # =================================================
        # TECHNICIAN PROFILE NOT FOUND
        # =================================================

        if not technician:

            flash(
                "Technician profile was not found.",
                "error"
            )

            return redirect(
                url_for("technician_dashboard")
            )

        technician_id = technician["technician_id"]

        print(
            "MY SERVICES - TECHNICIAN ID :",
            technician_id
        )

        # =================================================
        # GET ONLY THIS TECHNICIAN'S SERVICES
        # =================================================

        cursor.execute(
            """
            SELECT
                id,
                technician_id,
                service_name,
                category,
                description,
                service_charge,
                estimated_time,
                service_area,
                availability,
                status,
                created_at,
                updated_at
            FROM technician_services
            WHERE technician_id = %s
            ORDER BY created_at DESC, id DESC
            """,
            (technician_id,)
        )

        services = cursor.fetchall() or []

        # =================================================
        # SERVICE COUNTS
        # =================================================

        total_services = len(services)

        active_services = sum(
            1
            for service in services
            if (service.get("status") or "").strip().lower()
            == "active"
        )

        inactive_services = sum(
            1
            for service in services
            if (service.get("status") or "").strip().lower()
            == "inactive"
        )

        print(
            "MY SERVICES - TOTAL :",
            total_services
        )

        print(
            "MY SERVICES - ACTIVE :",
            active_services
        )

        print(
            "MY SERVICES - INACTIVE :",
            inactive_services
        )

        # =================================================
        # RENDER MY SERVICES PAGE
        # =================================================

        return render_template(
            "technician_my_services.html",

            services=services,

            technician_id=technician_id,

            total_services=total_services,

            active_services=active_services,

            inactive_services=inactive_services
        )

    # =====================================================
    # MYSQL ERROR
    # =====================================================

    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("TECHNICIAN MY SERVICES MYSQL ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to load your services.",
            "error"
        )

        return redirect(
            url_for("technician_dashboard")
        )

    # =====================================================
    # GENERAL ERROR
    # =====================================================

    except Exception as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("TECHNICIAN MY SERVICES ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to load your services.",
            "error"
        )

        return redirect(
            url_for("technician_dashboard")
        )

    # =====================================================
    # CLOSE DATABASE
    # =====================================================

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()

# =========================================================
# TECHNICIAN - MY PROFILE
# =========================================================

@app.route(
    "/technician/profile",
    methods=["GET"]
)
def technician_profile():

    # -----------------------------------------------------
    # LOGIN CHECK
    # -----------------------------------------------------

    if "user_id" not in session:

        flash(
            "Please login first.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    # -----------------------------------------------------
    # TECHNICIAN ROLE CHECK
    # -----------------------------------------------------

    if session.get(
        "role",
        ""
    ).strip().lower() != "technician":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    connection = None
    cursor = None

    try:

        # -------------------------------------------------
        # DATABASE CONNECTION
        # -------------------------------------------------

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        # -------------------------------------------------
        # GET TECHNICIAN PROFILE
        # -------------------------------------------------

        cursor.execute(
            """
            SELECT
                u.id,
                u.full_name,
                u.email,
                u.phone,
                u.role,

                t.id AS technician_id,
                t.experience,
                t.skills,
                t.specialization,
                t.service_area,
                t.availability,
                t.service_charge

            FROM users u

            INNER JOIN technicians t
                ON u.id = t.user_id

            WHERE u.id = %s
              AND LOWER(TRIM(u.role)) = 'technician'

            LIMIT 1
            """,
            (
                session["user_id"],
            )
        )

        technician = cursor.fetchone()

        # -------------------------------------------------
        # TECHNICIAN NOT FOUND
        # -------------------------------------------------

        if not technician:

            flash(
                "Technician profile was not found.",
                "error"
            )

            return redirect(
                url_for("technician_dashboard")
            )

        # -------------------------------------------------
        # UPDATE SESSION
        # -------------------------------------------------

        session["full_name"] = technician["full_name"]

        session["email"] = technician["email"]

        # -------------------------------------------------
        # OPEN PROFILE PAGE
        # -------------------------------------------------

        return render_template(
            "technician_profile.html",

            technician=technician,

            full_name=technician["full_name"],

            email=technician["email"]
        )

    # -----------------------------------------------------
    # MYSQL ERROR
    # -----------------------------------------------------

    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print(
            "\n===================================="
        )

        print(
            "TECHNICIAN PROFILE MYSQL ERROR"
        )

        print(
            error
        )

        print(
            "===================================="
        )

        flash(
            "Unable to load technician profile.",
            "error"
        )

        return redirect(
            url_for("technician_dashboard")
        )

    # -----------------------------------------------------
    # GENERAL ERROR
    # -----------------------------------------------------

    except Exception as error:

        if connection:
            connection.rollback()

        print(
            "\n===================================="
        )

        print(
            "TECHNICIAN PROFILE ERROR"
        )

        print(
            error
        )

        print(
            "===================================="
        )

        flash(
            "Unable to load technician profile.",
            "error"
        )

        return redirect(
            url_for("technician_dashboard")
        )

    # -----------------------------------------------------
    # CLOSE DATABASE
    # -----------------------------------------------------

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()


# =========================================================
# TECHNICIAN - NOTIFICATIONS
# =========================================================

@app.route("/technician/notifications", methods=["GET"])
def technician_notifications():

    # =====================================================
    # LOGIN CHECK
    # =====================================================

    if "user_id" not in session:

        flash(
            "Please login to view your notifications.",
            "error"
        )

        return redirect(
            url_for("login")
        )


    # =====================================================
    # TECHNICIAN ROLE CHECK
    # =====================================================

    if session.get(
        "role",
        ""
    ).strip().lower() != "technician":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(
            url_for("login")
        )


    technician_user_id = session.get("user_id")


    # =====================================================
    # GET NOTIFICATION FILTER
    # =====================================================

    selected_status = request.args.get(
        "status",
        "all"
    ).strip().lower()


    # =====================================================
    # VALID FILTER CHECK
    # =====================================================

    if selected_status not in [
        "all",
        "unread"
    ]:

        selected_status = "all"


    connection = None
    cursor = None


    try:

        # =================================================
        # DATABASE CONNECTION
        # =================================================

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )


        # =================================================
        # GET ALL TECHNICIAN NOTIFICATIONS
        #
        # IMPORTANT:
        # Workflow order is:
        #
        # New Repair Request
        #        ↓
        # Repair Request Accepted
        #        ↓
        # Repair Started
        #        ↓
        # Repair Completed
        #        ↓
        # Review Pending
        #
        # Therefore CASE comes BEFORE created_at.
        # =================================================

        cursor.execute(
            """
            SELECT
                id,
                user_id,
                title,
                message,
                is_read,
                created_at
            FROM notifications
            WHERE user_id = %s
            ORDER BY
                CASE
                    WHEN title = 'New Repair Request' THEN 1
                    WHEN title = 'Repair Request Accepted' THEN 2
                    WHEN title = 'Repair Started' THEN 3
                    WHEN title = 'Repair Completed' THEN 4
                    WHEN title = 'Review Pending' THEN 5
                    ELSE 6
                END ASC,
                created_at ASC,
                id ASC
            """,
            (
                technician_user_id,
            )
        )


        all_notifications = cursor.fetchall()


        # =================================================
        # TOTAL NOTIFICATIONS
        # =================================================

        total_notifications = len(
            all_notifications
        )


        # =================================================
        # UNREAD NOTIFICATIONS
        # =================================================

        unread_notifications = sum(
            1
            for notification in all_notifications
            if not notification["is_read"]
        )


        # =================================================
        # APPLY FILTER
        # =================================================

        if selected_status == "unread":

            notifications = [
                notification
                for notification in all_notifications
                if not notification["is_read"]
            ]

        else:

            notifications = all_notifications


        # =================================================
        # DEBUG INFORMATION
        # =================================================

        print("\n====================================")
        print("TECHNICIAN NOTIFICATIONS")
        print(
            "TECHNICIAN USER ID :",
            technician_user_id
        )
        print(
            "SELECTED STATUS :",
            selected_status
        )
        print(
            "TOTAL :",
            total_notifications
        )
        print(
            "UNREAD :",
            unread_notifications
        )
        print(
            "SHOWING :",
            len(notifications)
        )

        print("------------------------------------")

        for notification in notifications:

            print(
                "ID :",
                notification["id"],
                "| TITLE :",
                notification["title"],
                "| READ :",
                notification["is_read"]
            )

        print("====================================")


        # =================================================
        # OPEN NOTIFICATION PAGE
        # =================================================

        return render_template(
            "technician_notifications.html",

            notifications=notifications,

            total_notifications=total_notifications,

            unread_notifications=unread_notifications,

            selected_status=selected_status,

            full_name=session.get(
                "full_name",
                "Technician"
            )
        )


    # =====================================================
    # MYSQL ERROR
    # =====================================================

    except mysql.connector.Error as error:

        if connection:
            connection.rollback()


        print("\n====================================")
        print(
            "TECHNICIAN NOTIFICATIONS MYSQL ERROR"
        )
        print(error)
        print("====================================")


        flash(
            "Unable to load notifications.",
            "error"
        )


        return redirect(
            url_for("technician_dashboard")
        )


    # =====================================================
    # GENERAL ERROR
    # =====================================================

    except Exception as error:

        if connection:
            connection.rollback()


        print("\n====================================")
        print(
            "TECHNICIAN NOTIFICATIONS ERROR"
        )
        print(error)
        print("====================================")


        flash(
            "Unable to load notifications.",
            "error"
        )


        return redirect(
            url_for("technician_dashboard")
        )


    # =====================================================
    # CLOSE DATABASE
    # =====================================================

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()

# =========================================================
# TECHNICIAN - CLEAR ALL NOTIFICATIONS
# =========================================================

@app.route(
    "/technician/notifications/clear-all",
    methods=["POST"]
)
def technician_clear_all_notifications():

    # -----------------------------------------------------
    # LOGIN CHECK
    # -----------------------------------------------------

    if "user_id" not in session:

        flash(
            "Please login to manage your notifications.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    # -----------------------------------------------------
    # TECHNICIAN ROLE CHECK
    # -----------------------------------------------------

    if session.get(
        "role",
        ""
    ).strip().lower() != "technician":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    technician_user_id = session.get("user_id")

    connection = None
    cursor = None

    try:

        # -------------------------------------------------
        # DATABASE CONNECTION
        # -------------------------------------------------

        connection = get_db_connection()

        cursor = connection.cursor()

        # -------------------------------------------------
        # CLEAR ONLY CURRENT TECHNICIAN'S NOTIFICATIONS
        # -------------------------------------------------

        cursor.execute(
            """
            DELETE FROM notifications

            WHERE user_id = %s
            """,
            (
                technician_user_id,
            )
        )

        connection.commit()

        print("\n====================================")
        print("TECHNICIAN NOTIFICATIONS CLEARED")
        print(
            "TECHNICIAN USER ID :",
            technician_user_id
        )
        print("====================================")

        flash(
            "All notifications cleared successfully.",
            "success"
        )

        return redirect(
            url_for("technician_notifications")
        )

    # -----------------------------------------------------
    # MYSQL ERROR
    # -----------------------------------------------------

    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print(
            "TECHNICIAN CLEAR NOTIFICATIONS MYSQL ERROR"
        )
        print(error)
        print("====================================")

        flash(
            "Unable to clear notifications.",
            "error"
        )

        return redirect(
            url_for("technician_notifications")
        )

    # -----------------------------------------------------
    # GENERAL ERROR
    # -----------------------------------------------------

    except Exception as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print(
            "TECHNICIAN CLEAR NOTIFICATIONS ERROR"
        )
        print(error)
        print("====================================")

        flash(
            "Unable to clear notifications.",
            "error"
        )

        return redirect(
            url_for("technician_notifications")
        )

    # -----------------------------------------------------
    # CLOSE DATABASE
    # -----------------------------------------------------

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()

# =========================================================
# TECHNICIAN - ALL NOTIFICATIONS PAGE
# =========================================================

@app.route("/technician/notifications/all", methods=["GET"])
def technician_all_notifications():

    # =====================================================
    # LOGIN CHECK
    # =====================================================

    if "user_id" not in session:

        flash(
            "Please login to view your notifications.",
            "error"
        )

        return redirect(url_for("login"))


    # =====================================================
    # TECHNICIAN ROLE CHECK
    # =====================================================

    if session.get(
        "role",
        ""
    ).strip().lower() != "technician":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(url_for("login"))


    technician_user_id = session.get("user_id")

    connection = None
    cursor = None


    try:

        # =================================================
        # DATABASE CONNECTION
        # =================================================

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )


        # =================================================
        # GET ALL NOTIFICATIONS
        # =================================================

        cursor.execute(
            """
            SELECT
                id,
                user_id,
                title,
                message,
                is_read,
                created_at

            FROM notifications

            WHERE user_id = %s

            ORDER BY created_at DESC
            """,
            (
                technician_user_id,
            )
        )

        notifications = cursor.fetchall()


        # =================================================
        # COUNTS
        # =================================================

        total_notifications = len(
            notifications
        )

        unread_notifications = sum(
            1
            for notification in notifications
            if not notification["is_read"]
        )


        # =================================================
        # OPEN ALL NOTIFICATIONS PAGE
        # =================================================

        return render_template(
            "technician_all_notifications.html",

            notifications=notifications,

            total_notifications=total_notifications,

            unread_notifications=unread_notifications,

            full_name=session.get(
                "full_name",
                "Technician"
            )
        )


    # =====================================================
    # MYSQL ERROR
    # =====================================================

    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("TECHNICIAN ALL NOTIFICATIONS MYSQL ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to load notifications.",
            "error"
        )

        return redirect(
            url_for("technician_dashboard")
        )


    # =====================================================
    # GENERAL ERROR
    # =====================================================

    except Exception as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("TECHNICIAN ALL NOTIFICATIONS ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to load notifications.",
            "error"
        )

        return redirect(
            url_for("technician_dashboard")
        )


    # =====================================================
    # CLOSE DATABASE
    # =====================================================

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()

# =========================================================
# TECHNICIAN - UNREAD NOTIFICATIONS PAGE
# =========================================================

@app.route("/technician/notifications/unread", methods=["GET"])
def technician_unread_notifications():

    # LOGIN CHECK
    if "user_id" not in session:

        flash(
            "Please login to view your notifications.",
            "error"
        )

        return redirect(url_for("login"))

    # TECHNICIAN ROLE CHECK
    if session.get("role", "").strip().lower() != "technician":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(url_for("login"))

    technician_user_id = session.get("user_id")

    connection = None
    cursor = None

    try:

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        # GET ONLY UNREAD NOTIFICATIONS
        cursor.execute(
            """
            SELECT
                id,
                user_id,
                title,
                message,
                is_read,
                created_at
            FROM notifications
            WHERE user_id = %s
              AND is_read = 0
            ORDER BY created_at DESC
            """,
            (
                technician_user_id,
            )
        )

        notifications = cursor.fetchall()

        # GET TOTAL COUNT
        cursor.execute(
            """
            SELECT COUNT(*) AS total
            FROM notifications
            WHERE user_id = %s
            """,
            (
                technician_user_id,
            )
        )

        total_result = cursor.fetchone()

        total_notifications = total_result["total"]

        # UNREAD COUNT
        unread_notifications = len(notifications)

        return render_template(
            "technician_unread_notifications.html",

            notifications=notifications,

            total_notifications=total_notifications,

            unread_notifications=unread_notifications,

            full_name=session.get(
                "full_name",
                "Technician"
            )
        )

    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("TECHNICIAN UNREAD NOTIFICATIONS MYSQL ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to load unread notifications.",
            "error"
        )

        return redirect(
            url_for("technician_dashboard")
        )

    except Exception as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("TECHNICIAN UNREAD NOTIFICATIONS ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to load unread notifications.",
            "error"
        )

        return redirect(
            url_for("technician_dashboard")
        )

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()

# =========================================================
# TECHNICIAN - MARK ALL NOTIFICATIONS AS READ
# =========================================================

@app.route(
    "/technician/notifications/mark-all-read",
    methods=["POST"]
)
def technician_mark_all_notifications_as_read():

    print("\n====================================")
    print("TECHNICIAN MARK ALL NOTIFICATIONS")
    print("SESSION :", dict(session))
    print("====================================")

    # LOGIN CHECK
    if "user_id" not in session:
        return redirect(url_for("login"))

    # ROLE CHECK
    if session.get("role", "").strip().lower() != "technician":
        session.clear()
        flash("Unauthorized access.", "error")
        return redirect(url_for("login"))

    technician_user_id = session.get("user_id")

    connection = None
    cursor = None

    try:

        connection = get_db_connection()

        cursor = connection.cursor()

        # ONLY THIS TECHNICIAN'S NOTIFICATIONS
        cursor.execute(
            """
            UPDATE notifications
            SET is_read = 1
            WHERE user_id = %s
            """,
            (
                technician_user_id,
            )
        )

        connection.commit()

        print(
            "ALL NOTIFICATIONS MARKED READ FOR USER :",
            technician_user_id
        )

        flash(
            "All notifications marked as read.",
            "success"
        )

        return redirect(
            url_for("technician_notifications")
        )

    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("TECHNICIAN MARK ALL NOTIFICATIONS ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to mark all notifications as read.",
            "error"
        )

        return redirect(
            url_for("technician_notifications")
        )

    except Exception as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("TECHNICIAN MARK ALL NOTIFICATIONS ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to mark all notifications as read.",
            "error"
        )

        return redirect(
            url_for("technician_notifications")
        )

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()

# =========================================================
# TECHNICIAN - MARK NOTIFICATION AS READ
# =========================================================

@app.route(
    "/technician/notifications/<int:notification_id>/read",
    methods=["POST"]
)
def technician_mark_notification_as_read(notification_id):

    # =====================================================
    # LOGIN CHECK
    # =====================================================

    if "user_id" not in session:

        flash(
            "Please login to view your notifications.",
            "error"
        )

        return redirect(url_for("login"))


    # =====================================================
    # TECHNICIAN ROLE CHECK
    # =====================================================

    if session.get("role", "").strip().lower() != "technician":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(url_for("login"))


    technician_user_id = session.get("user_id")

    connection = None
    cursor = None

    try:

        # =================================================
        # DATABASE CONNECTION
        # =================================================

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )


        # =================================================
        # MARK ONLY THIS TECHNICIAN'S NOTIFICATION
        # =================================================

        cursor.execute(
            """
            UPDATE notifications
            SET is_read = 1
            WHERE id = %s
              AND user_id = %s
            """,
            (
                notification_id,
                technician_user_id
            )
        )


        connection.commit()


        # =================================================
        # RETURN TO TECHNICIAN NOTIFICATIONS
        # =================================================

        return redirect(
            url_for("technician_notifications")
        )


    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("TECHNICIAN MARK NOTIFICATION ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to mark notification as read.",
            "error"
        )

        return redirect(
            url_for("technician_notifications")
        )


    except Exception as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("TECHNICIAN MARK NOTIFICATION ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to mark notification as read.",
            "error"
        )

        return redirect(
            url_for("technician_notifications")
        )


    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()


# =========================================================
# TECHNICIAN - EDIT PROFILE
# =========================================================

@app.route(
    "/technician/profile/edit",
    methods=["GET", "POST"]
)
def technician_profile_edit():

    # -----------------------------------------------------
    # LOGIN CHECK
    # -----------------------------------------------------

    if "user_id" not in session:

        flash(
            "Please login first.",
            "error"
        )

        return redirect(
            url_for("login")
        )


    # -----------------------------------------------------
    # TECHNICIAN ROLE CHECK
    # -----------------------------------------------------

    if session.get(
        "role",
        ""
    ).strip().lower() != "technician":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(
            url_for("login")
        )


    connection = None
    cursor = None


    try:

        # -------------------------------------------------
        # DATABASE CONNECTION
        # -------------------------------------------------

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )


        # -------------------------------------------------
        # GET TECHNICIAN DATA
        # -------------------------------------------------

        cursor.execute(
            """
            SELECT
                u.id AS user_id,
                u.full_name,
                u.email,
                u.phone,

                t.id AS technician_id,
                t.experience,
                t.skills,
                t.specialization,
                t.service_area,
                t.availability,
                t.service_charge

            FROM users u

            INNER JOIN technicians t
                ON u.id = t.user_id

            WHERE u.id = %s

            AND LOWER(TRIM(u.role)) = 'technician'

            LIMIT 1
            """,
            (
                session["user_id"],
            )
        )


        technician = cursor.fetchone()


        # -------------------------------------------------
        # TECHNICIAN NOT FOUND
        # -------------------------------------------------

        if not technician:

            flash(
                "Technician profile was not found.",
                "error"
            )

            return redirect(
                url_for("technician_dashboard")
            )


        # =================================================
        # UPDATE PROFILE
        # =================================================

        if request.method == "POST":

            full_name = request.form.get(
                "full_name",
                ""
            ).strip()

            phone = request.form.get(
                "phone",
                ""
            ).strip()

            experience = request.form.get(
                "experience",
                ""
            ).strip()

            skills = request.form.get(
                "skills",
                ""
            ).strip()

            specialization = request.form.get(
                "specialization",
                ""
            ).strip()

            service_area = request.form.get(
                "service_area",
                ""
            ).strip()

            availability = request.form.get(
                "availability",
                ""
            ).strip()

            service_charge = request.form.get(
                "service_charge",
                ""
            ).strip()


            # -------------------------------------------------
            # BASIC VALIDATION
            # -------------------------------------------------

            if not full_name:

                flash(
                    "Full name is required.",
                    "error"
                )

                return redirect(
                    url_for("technician_profile_edit")
                )


            if not phone:

                flash(
                    "Phone number is required.",
                    "error"
                )

                return redirect(
                    url_for("technician_profile_edit")
                )


            # -------------------------------------------------
            # SERVICE CHARGE VALIDATION
            # -------------------------------------------------

            if service_charge:

                try:

                    service_charge_value = float(
                        service_charge
                    )

                    if service_charge_value < 0:

                        raise ValueError

                except ValueError:

                    flash(
                        "Please enter a valid service charge.",
                        "error"
                    )

                    return redirect(
                        url_for(
                            "technician_profile_edit"
                        )
                    )

            else:

                service_charge_value = 0


            # -------------------------------------------------
            # UPDATE USERS TABLE
            # -------------------------------------------------

            cursor.execute(
                """
                UPDATE users

                SET
                    full_name = %s,
                    phone = %s

                WHERE id = %s
                """,
                (
                    full_name,
                    phone,
                    session["user_id"]
                )
            )


            # -------------------------------------------------
            # UPDATE TECHNICIANS TABLE
            # -------------------------------------------------

            cursor.execute(
                """
                UPDATE technicians

                SET
                    experience = %s,
                    skills = %s,
                    specialization = %s,
                    service_area = %s,
                    availability = %s,
                    service_charge = %s

                WHERE id = %s
                """,
                (
                    experience,
                    skills,
                    specialization,
                    service_area,
                    availability,
                    service_charge_value,
                    technician["technician_id"]
                )
            )


            # -------------------------------------------------
            # SAVE CHANGES
            # -------------------------------------------------

            connection.commit()


            # -------------------------------------------------
            # UPDATE SESSION
            # -------------------------------------------------

            session["full_name"] = full_name


            flash(
                "Profile updated successfully.",
                "success"
            )


            return redirect(
                url_for("technician_profile")
            )


        # =================================================
        # OPEN EDIT PAGE
        # =================================================

        return render_template(
            "technician_profile_edit.html",
            technician=technician,
            full_name=technician["full_name"],
            email=technician["email"]
        )


    # =====================================================
    # MYSQL ERROR
    # =====================================================

    except mysql.connector.Error as error:

        if connection:

            connection.rollback()


        print("\n====================================")
        print("TECHNICIAN PROFILE EDIT MYSQL ERROR")
        print(error)
        print("====================================")


        flash(
            "Unable to update technician profile.",
            "error"
        )


        return redirect(
            url_for("technician_dashboard")
        )


    # =====================================================
    # GENERAL ERROR
    # =====================================================

    except Exception as error:

        if connection:

            connection.rollback()


        print("\n====================================")
        print("TECHNICIAN PROFILE EDIT ERROR")
        print(error)
        print("====================================")


        flash(
            "Unable to update technician profile.",
            "error"
        )


        return redirect(
            url_for("technician_dashboard")
        )


    # =====================================================
    # CLOSE DATABASE
    # =====================================================

    finally:

        if cursor:

            cursor.close()

        if connection:

            connection.close()
            
# =========================================================
# TECHNICIAN - UPDATE PROFILE
# =========================================================

@app.route(
    "/technician/update-profile",
    methods=["GET", "POST"]
)
def technician_update_profile():

    print("\n====================================")
    print("TECHNICIAN UPDATE PROFILE")
    print("SESSION :", dict(session))
    print("====================================")

    # -----------------------------------------------------
    # LOGIN CHECK
    # -----------------------------------------------------

    if "user_id" not in session:

        flash(
            "Please login first.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    # -----------------------------------------------------
    # TECHNICIAN ROLE CHECK
    # -----------------------------------------------------

    if session.get(
        "role",
        ""
    ).strip().lower() != "technician":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    technician_user_id = session.get("user_id")

    connection = None
    cursor = None

    try:

        # =================================================
        # DATABASE CONNECTION
        # =================================================

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        # =================================================
        # GET CURRENT TECHNICIAN PROFILE
        # =================================================

        cursor.execute(
            """
            SELECT
                t.id AS technician_id,
                u.id AS user_id,
                u.full_name,
                u.email,
                u.phone,
                u.role,

                t.experience,
                t.skills,
                t.specialization,
                t.service_area,
                t.availability,
                t.service_charge

            FROM technicians t
        
            INNER JOIN customers c
                ON c.id = rr.customer_id

            INNER JOIN users u
                ON u.id = c.user_id

            WHERE t.user_id = %s

              AND LOWER(TRIM(u.role))
                  = 'technician'

            LIMIT 1
            """,
            (
                technician_user_id,
            )
        )

        technician = cursor.fetchone()

        print(
            "TECHNICIAN PROFILE :",
            technician
        )

        # =================================================
        # PROFILE NOT FOUND
        # =================================================

        if not technician:

            flash(
                "Technician profile was not found.",
                "error"
            )

            return redirect(
                url_for("technician_dashboard")
            )

        # =================================================
        # POST - UPDATE PROFILE
        # =================================================

        if request.method == "POST":

            # -------------------------------------------------
            # GET FORM VALUES
            # -------------------------------------------------

            full_name = request.form.get(
                "full_name",
                ""
            ).strip()

            email = request.form.get(
                "email",
                ""
            ).strip().lower()

            phone = request.form.get(
                "phone",
                ""
            ).strip()

            experience = request.form.get(
                "experience",
                ""
            ).strip()

            skills = request.form.get(
                "skills",
                ""
            ).strip()

            specialization = request.form.get(
                "specialization",
                ""
            ).strip()

            service_area = request.form.get(
                "service_area",
                ""
            ).strip()

            availability = request.form.get(
                "availability",
                ""
            ).strip()

            service_charge = request.form.get(
                "service_charge",
                ""
            ).strip()

            # =================================================
            # BASIC VALIDATION
            # =================================================

            if not full_name:

                flash(
                    "Full name is required.",
                    "error"
                )

                return render_template(
                    "technician_update_profile.html",
                    technician=technician,
                    full_name=full_name,
                    email=email
                )

            if not email:

                flash(
                    "Email address is required.",
                    "error"
                )

                return render_template(
                    "technician_update_profile.html",
                    technician=technician,
                    full_name=full_name,
                    email=email
                )

            # =================================================
            # CHECK EMAIL
            # =================================================
            # Prevent another user's email from being used.
            # =================================================

            cursor.execute(
                """
                SELECT
                    id
                FROM users
                WHERE LOWER(TRIM(email)) = %s
                  AND id != %s
                LIMIT 1
                """,
                (
                    email,
                    technician_user_id
                )
            )

            existing_email = cursor.fetchone()

            if existing_email:

                flash(
                    "This email address is already being used by another account.",
                    "error"
                )

                return render_template(
                    "technician_update_profile.html",
                    technician=technician,
                    full_name=full_name,
                    email=email
                )

            # =================================================
            # SERVICE CHARGE VALIDATION
            # =================================================

            if service_charge:

                try:

                    service_charge = float(
                        service_charge
                    )

                    if service_charge < 0:
                        raise ValueError

                except (ValueError, TypeError):

                    flash(
                        "Please enter a valid service charge.",
                        "error"
                    )

                    return render_template(
                        "technician_update_profile.html",
                        technician=technician,
                        full_name=full_name,
                        email=email
                    )

            else:

                service_charge = 0

            # =================================================
            # UPDATE USERS TABLE
            # =================================================

            cursor.execute(
                """
                UPDATE users
                SET
                    full_name = %s,
                    email = %s,
                    phone = %s
                WHERE id = %s
                  AND LOWER(TRIM(role)) = 'technician'
                """,
                (
                    full_name,
                    email,
                    phone,
                    technician_user_id
                )
            )

            # =================================================
            # UPDATE TECHNICIANS TABLE
            # =================================================

            cursor.execute(
                """
                UPDATE technicians
                SET
                    experience = %s,
                    skills = %s,
                    specialization = %s,
                    service_area = %s,
                    availability = %s,
                    service_charge = %s
                WHERE user_id = %s
                """,
                (
                    experience,
                    skills,
                    specialization,
                    service_area,
                    availability,
                    service_charge,
                    technician_user_id
                )
            )

            # =================================================
            # IMPORTANT UPDATE NOTIFICATION PREFERENCE
            # =================================================
            #
            # IMPORTANT:
            # This checks ONLY the currently logged-in
            # technician's preference using user_id.
            #
            # ON  -> Profile Updated notification
            # OFF -> No Profile Updated notification
            #
            # =================================================

            cursor.execute(
                """
                SELECT
                    id,
                    important_updates
                FROM technician_notification_preferences
                WHERE user_id = %s
                LIMIT 1
                """,
                (
                    technician_user_id,
                )
            )

            notification_preference = cursor.fetchone()

            # =================================================
            # IF NO PREFERENCE RECORD EXISTS
            # CREATE ONE WITH IMPORTANT UPDATES ON
            # =================================================

            if notification_preference is None:

                cursor.execute(
                    """
                    INSERT INTO technician_notification_preferences
                    (
                        user_id,
                        repair_request_notifications,
                        dashboard_notifications,
                        email_notifications,
                        important_updates
                    )
                    VALUES
                    (
                        %s,
                        1,
                        1,
                        1,
                        1
                    )
                    """,
                    (
                        technician_user_id,
                    )
                )

                important_updates_enabled = True

                print(
                    "IMPORTANT UPDATES PREFERENCE : DEFAULT ON"
                )

            else:

                important_updates_enabled = bool(
                    notification_preference[
                        "important_updates"
                    ]
                )

                print(
                    "IMPORTANT UPDATES PREFERENCE :",
                    important_updates_enabled
                )

            # =================================================
            # SAVE PROFILE + PREFERENCE CHANGES
            # =================================================

            connection.commit()

            # =================================================
            # UPDATE SESSION
            # =================================================

            session["full_name"] = full_name
            session["email"] = email

            # =================================================
            # CREATE PROFILE UPDATED NOTIFICATION
            # =================================================
            #
            # IMPORTANT:
            # Notification is created directly here.
            #
            # It is addressed to ONLY the technician who
            # updated his/her own profile.
            #
            # No other technician receives it.
            #
            # =================================================

            profile_notification_created = False

            if important_updates_enabled:

                notification_connection = None
                notification_cursor = None

                try:

                    notification_connection = (
                        get_db_connection()
                    )

                    notification_cursor = (
                        notification_connection.cursor()
                    )

                    notification_cursor.execute(
                        """
                        INSERT INTO notifications
                        (
                            user_id,
                            request_id,
                            title,
                            message,
                            is_read,
                            created_at
                        )
                        VALUES
                        (
                            %s,
                            NULL,
                            %s,
                            %s,
                            0,
                            NOW()
                        )
                        """,
                        (
                            technician_user_id,
                            "Profile Updated",
                            "Your technician profile information has been updated successfully."
                        )
                    )

                    notification_connection.commit()

                    profile_notification_created = True

                    print(
                        "\n===================================="
                    )
                    print(
                        "PROFILE UPDATE NOTIFICATION CREATED"
                    )
                    print(
                        "TECHNICIAN USER ID :",
                        technician_user_id
                    )
                    print(
                        "TITLE : Profile Updated"
                    )
                    print(
                        "IMPORTANT UPDATES : ON"
                    )
                    print(
                        "===================================="
                    )

                except mysql.connector.Error as notification_error:

                    if notification_connection:
                        notification_connection.rollback()

                    print(
                        "\n===================================="
                    )
                    print(
                        "PROFILE UPDATE NOTIFICATION MYSQL ERROR"
                    )
                    print(
                        notification_error
                    )
                    print(
                        "===================================="
                    )

                except Exception as notification_error:

                    if notification_connection:
                        notification_connection.rollback()

                    print(
                        "\n===================================="
                    )
                    print(
                        "PROFILE UPDATE NOTIFICATION ERROR"
                    )
                    print(
                        notification_error
                    )
                    print(
                        "===================================="
                    )

                finally:

                    if notification_cursor:
                        notification_cursor.close()

                    if notification_connection:
                        notification_connection.close()

            else:

                print(
                    "\n===================================="
                )
                print(
                    "PROFILE UPDATE NOTIFICATION NOT CREATED"
                )
                print(
                    "TECHNICIAN USER ID :",
                    technician_user_id
                )
                print(
                    "REASON : IMPORTANT UPDATES OFF"
                )
                print(
                    "===================================="
                )

            # =================================================
            # FINAL DEBUG
            # =================================================

            print(
                "\n===================================="
            )
            print(
                "TECHNICIAN PROFILE UPDATED SUCCESSFULLY"
            )
            print(
                "USER ID :",
                technician_user_id
            )
            print(
                "NAME :",
                full_name
            )
            print(
                "EMAIL :",
                email
            )
            print(
                "IMPORTANT UPDATES :",
                "ON"
                if important_updates_enabled
                else "OFF"
            )
            print(
                "PROFILE NOTIFICATION :",
                "CREATED"
                if profile_notification_created
                else "NOT CREATED"
            )
            print(
                "===================================="
            )

            # =================================================
            # SUCCESS MESSAGE
            # =================================================

            flash(
                "Profile updated successfully.",
                "success"
            )

            return redirect(
                url_for(
                    "technician_profile"
                )
            )

        # =================================================
        # GET - OPEN UPDATE PROFILE PAGE
        # =================================================

        return render_template(
            "technician_update_profile.html",
            technician=technician,
            full_name=technician.get(
                "full_name",
                ""
            ),
            email=technician.get(
                "email",
                ""
            )
        )

    # =====================================================
    # MYSQL ERROR
    # =====================================================

    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print(
            "\n===================================="
        )

        print(
            "TECHNICIAN UPDATE PROFILE MYSQL ERROR"
        )

        print(
            error
        )

        print(
            "===================================="
        )

        flash(
            "Unable to update technician profile.",
            "error"
        )

        return redirect(
            url_for(
                "technician_profile"
            )
        )

    # =====================================================
    # GENERAL ERROR
    # =====================================================

    except Exception as error:

        if connection:
            connection.rollback()

        print(
            "\n===================================="
        )

        print(
            "TECHNICIAN UPDATE PROFILE ERROR"
        )

        print(
            error
        )

        print(
            "===================================="
        )

        flash(
            "Unable to update technician profile.",
            "error"
        )

        return redirect(
            url_for(
                "technician_profile"
            )
        )

    # =====================================================
    # CLOSE DATABASE
    # =====================================================

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()

# =========================================================
# DEACTIVATE TECHNICIAN SERVICE
# =========================================================

@app.route("/technician/deactivate-service/<int:service_id>", methods=["POST"])
def technician_deactivate_service(service_id):

    # =====================================================
    # LOGIN CHECK
    # =====================================================

    if "user_id" not in session:
        flash("Please login first.", "error")
        return redirect(url_for("login"))

    # =====================================================
    # TECHNICIAN ROLE CHECK
    # =====================================================

    if session.get("role", "").strip().lower() != "technician":
        session.clear()
        flash("Unauthorized access.", "error")
        return redirect(url_for("login"))

    user_id = session.get("user_id")
    notification = session.get("notification")
    connection = None
    cursor = None

    try:

        # =================================================
        # DATABASE CONNECTION
        # =================================================

        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        # =================================================
        # GET ACTUAL TECHNICIAN ID
        # =================================================

        cursor.execute(
            """
            SELECT
                id AS technician_id
            FROM technicians
            WHERE user_id = %s
            LIMIT 1
            """,
            (user_id,)
        )

        technician = cursor.fetchone()

        if not technician:
            flash("Technician profile was not found.", "error")
            return redirect(url_for("technician_my_services"))

        technician_id = technician["technician_id"]

        # =================================================
        # CHECK SERVICE BELONGS TO THIS TECHNICIAN
        # =================================================

        cursor.execute(
            """
            SELECT id
            FROM technician_services
            WHERE id = %s
              AND technician_id = %s
            LIMIT 1
            """,
            (service_id, technician_id)
        )

        service = cursor.fetchone()

        if not service:
            flash("Service not found.", "error")
            return redirect(url_for("technician_my_services"))

        # =================================================
        # DEACTIVATE SERVICE
        # =================================================

        cursor.execute(
            """
            UPDATE technician_services
            SET status = 'inactive',
                updated_at = NOW()
            WHERE id = %s
              AND technician_id = %s
            """,
            (service_id, technician_id)
        )

        connection.commit()

        print("\n====================================")
        print("SERVICE DEACTIVATED")
        print("SERVICE ID :", service_id)
        print("TECHNICIAN ID :", technician_id)
        print("====================================")

        flash("Service deactivated successfully.", "success")

        return redirect(
            url_for("technician_my_services")
        )

    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("DEACTIVATE SERVICE MYSQL ERROR")
        print(error)
        print("====================================")

        flash("Unable to deactivate service.", "error")

        return redirect(
            url_for("technician_my_services")
        )

    except Exception as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("DEACTIVATE SERVICE ERROR")
        print(error)
        print("====================================")

        flash("Unable to deactivate service.", "error")

        return redirect(
            url_for("technician_my_services")
        )

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()

# =========================================================
# ACTIVATE TECHNICIAN SERVICE
# =========================================================

@app.route("/technician/activate-service/<int:service_id>", methods=["POST"])
def technician_activate_service(service_id):

    if "user_id" not in session:
        flash("Please login first.", "error")
        return redirect(url_for("login"))

    if session.get("role", "").strip().lower() != "technician":
        session.clear()
        flash("Unauthorized access.", "error")
        return redirect(url_for("login"))

    user_id = session.get("user_id")

    connection = None
    cursor = None

    try:

        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        # GET TECHNICIAN ID
        cursor.execute(
            """
            SELECT id AS technician_id
            FROM technicians
            WHERE user_id = %s
            LIMIT 1
            """,
            (user_id,)
        )

        technician = cursor.fetchone()

        if not technician:
            flash("Technician profile was not found.", "error")
            return redirect(url_for("technician_my_services"))

        technician_id = technician["technician_id"]

        # CHECK SERVICE BELONGS TO THIS TECHNICIAN
        cursor.execute(
            """
            SELECT id, status
            FROM technician_services
            WHERE id = %s
              AND technician_id = %s
            LIMIT 1
            """,
            (service_id, technician_id)
        )

        service = cursor.fetchone()

        if not service:
            flash("Service not found.", "error")
            return redirect(url_for("technician_my_services"))

        # ACTIVATE SERVICE
        cursor.execute(
            """
            UPDATE technician_services
            SET status = 'active',
                updated_at = NOW()
            WHERE id = %s
              AND technician_id = %s
            """,
            (service_id, technician_id)
        )

        connection.commit()

        print("\n====================================")
        print("SERVICE ACTIVATED")
        print("SERVICE ID :", service_id)
        print("TECHNICIAN ID :", technician_id)
        print("====================================")

        flash("Service activated successfully.", "success")

        return redirect(
            url_for("technician_my_services")
        )

    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("ACTIVATE SERVICE MYSQL ERROR")
        print(error)
        print("====================================")

        flash("Unable to activate service.", "error")

        return redirect(
            url_for("technician_my_services")
        )

    except Exception as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("ACTIVATE SERVICE ERROR")
        print(error)
        print("====================================")

        flash("Unable to activate service.", "error")

        return redirect(
            url_for("technician_my_services")
        )

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()

                
# =========================================================
# TECHNICIAN ADD SERVICE
# =========================================================

@app.route(
    "/technician/my-services/add",
    methods=["GET", "POST"]
)
def technician_add_service():

    # =====================================================
    # LOGIN CHECK
    # =====================================================

    if "user_id" not in session:
        flash("Please login first.", "error")
        return redirect(url_for("login"))

    # =====================================================
    # TECHNICIAN ROLE CHECK
    # =====================================================

    if session.get("role", "").strip().lower() != "technician":

        session.clear()

        flash("Unauthorized access.", "error")

        return redirect(url_for("login"))

    user_id = session.get("user_id")

    connection = None
    cursor = None

    try:

        # =================================================
        # DATABASE CONNECTION
        # =================================================

        connection = get_db_connection()

        cursor = connection.cursor(dictionary=True)

        # =================================================
        # GET ACTUAL TECHNICIAN ID
        # =================================================

        cursor.execute(
            """
            SELECT
                t.id AS technician_id
            FROM technicians t
            INNER JOIN users u
                ON t.user_id = u.id
            WHERE u.id = %s
              AND LOWER(TRIM(u.role)) = 'technician'
            LIMIT 1
            """,
            (user_id,)
        )

        technician = cursor.fetchone()

        # =================================================
        # TECHNICIAN NOT FOUND
        # =================================================

        if not technician:

            flash(
                "Technician profile was not found.",
                "error"
            )

            return redirect(
                url_for("technician_dashboard")
            )

        technician_id = technician["technician_id"]

        print(
            "ADD SERVICE - TECHNICIAN ID :",
            technician_id
        )

        # =================================================
        # POST - SAVE SERVICE
        # =================================================

        if request.method == "POST":

            # =============================================
            # GET FORM DATA
            # =============================================

            service_name = (
                request.form.get("service_name", "")
                .strip()
            )

            category = (
                request.form.get("category", "")
                .strip()
            )

            description = (
                request.form.get("description", "")
                .strip()
            )

            service_charge_text = (
                request.form.get("service_charge", "")
                .strip()
            )

            estimated_time = (
                request.form.get("estimated_time", "")
                .strip()
            )

            service_area = (
                request.form.get("service_area", "")
                .strip()
            )

            availability = (
                request.form.get("availability", "")
                .strip()
            )

            # =============================================
            # REQUIRED FIELD VALIDATION
            # =============================================

            if not service_name:

                flash(
                    "Service name is required.",
                    "error"
                )

                return render_template(
                    "technician_add_service.html",
                    technician_id=technician_id
                )

            if not category:

                flash(
                    "Please select a service category.",
                    "error"
                )

                return render_template(
                    "technician_add_service.html",
                    technician_id=technician_id
                )

            if not service_charge_text:

                flash(
                    "Service charge is required.",
                    "error"
                )

                return render_template(
                    "technician_add_service.html",
                    technician_id=technician_id
                )

            # =============================================
            # SERVICE CHARGE VALIDATION
            # =============================================

            try:

                service_charge = float(
                    service_charge_text
                )

                if service_charge < 0:

                    raise ValueError

            except (ValueError, TypeError):

                flash(
                    "Please enter a valid service charge.",
                    "error"
                )

                return render_template(
                    "technician_add_service.html",
                    technician_id=technician_id
                )

            # =============================================
            # INSERT SERVICE
            # =============================================

            cursor.execute(
                """
                INSERT INTO technician_services (
                    technician_id,
                    service_name,
                    category,
                    description,
                    service_charge,
                    estimated_time,
                    service_area,
                    availability,
                    status
                )
                VALUES (
                    %s,
                    %s,
                    %s,
                    %s,
                    %s,
                    %s,
                    %s,
                    %s,
                    'Active'
                )
                """,
                (
                    technician_id,
                    service_name,
                    category,
                    description or None,
                    service_charge,
                    estimated_time or None,
                    service_area or None,
                    availability or None
                )
            )

            # =============================================
            # COMMIT
            # =============================================

            connection.commit()

            print("\n====================================")
            print("SERVICE CREATED SUCCESSFULLY")
            print("TECHNICIAN ID :", technician_id)
            print("SERVICE NAME :", service_name)
            print("CATEGORY :", category)
            print("SERVICE CHARGE :", service_charge)
            print("====================================")

            flash(
                "Service added successfully.",
                "success"
            )

            # =============================================
            # RETURN TO MY SERVICES
            # =============================================

            return redirect(
                url_for("technician_my_services")
            )

        # =================================================
        # GET - OPEN FORM
        # =================================================

        return render_template(
            "technician_add_service.html",
            technician_id=technician_id
        )

    # =====================================================
    # MYSQL ERROR
    # =====================================================

    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("TECHNICIAN ADD SERVICE MYSQL ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to save the service.",
            "error"
        )

        return redirect(
            url_for("technician_my_services")
        )

    # =====================================================
    # GENERAL ERROR
    # =====================================================

    except Exception as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("TECHNICIAN ADD SERVICE ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to save the service.",
            "error"
        )

        return redirect(
            url_for("technician_my_services")
        )

    # =====================================================
    # CLOSE DATABASE
    # =====================================================

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()

# =========================================================
# TECHNICIAN EDIT SERVICE
# =========================================================

@app.route("/technician/edit-service/<int:service_id>", methods=["GET", "POST"])
def technician_edit_service(service_id):

    # =====================================================
    # LOGIN CHECK
    # =====================================================

    if "user_id" not in session:
        flash("Please login first.", "error")
        return redirect(url_for("login"))

    # =====================================================
    # TECHNICIAN ROLE CHECK
    # =====================================================

    if session.get("role", "").strip().lower() != "technician":

        session.clear()

        flash("Unauthorized access.", "error")

        return redirect(url_for("login"))

    user_id = session.get("user_id")

    connection = None
    cursor = None

    try:

        # =================================================
        # DATABASE CONNECTION
        # =================================================

        connection = get_db_connection()

        cursor = connection.cursor(dictionary=True)

        # =================================================
        # GET ACTUAL TECHNICIAN ID
        # =================================================

        cursor.execute(
            """
            SELECT
                t.id AS technician_id
            FROM technicians t
            INNER JOIN users u
                ON t.user_id = u.id
            WHERE u.id = %s
              AND LOWER(TRIM(u.role)) = 'technician'
            LIMIT 1
            """,
            (user_id,)
        )

        technician = cursor.fetchone()

        if not technician:

            flash(
                "Technician profile was not found.",
                "error"
            )

            return redirect(
                url_for("technician_dashboard")
            )

        technician_id = technician["technician_id"]

        # =================================================
        # GET ONLY THIS TECHNICIAN'S SERVICE
        # =================================================

        cursor.execute(
            """
            SELECT
                id,
                technician_id,
                service_name,
                category,
                description,
                service_charge,
                estimated_time,
                service_area,
                availability,
                status
            FROM technician_services
            WHERE id = %s
              AND technician_id = %s
            LIMIT 1
            """,
            (service_id, technician_id)
        )

        service = cursor.fetchone()

        # =================================================
        # SERVICE NOT FOUND
        # =================================================

        if not service:

            flash(
                "Service not found or you are not authorized to edit it.",
                "error"
            )

            return redirect(
                url_for("technician_my_services")
            )

        # =================================================
        # UPDATE SERVICE
        # =================================================

        if request.method == "POST":

            service_name = request.form.get(
                "service_name", ""
            ).strip()

            category = request.form.get(
                "category", ""
            ).strip()

            description = request.form.get(
                "description", ""
            ).strip()

            service_charge = request.form.get(
                "service_charge", ""
            ).strip()

            estimated_time = request.form.get(
                "estimated_time", ""
            ).strip()

            service_area = request.form.get(
                "service_area", ""
            ).strip()

            availability = request.form.get(
                "availability", ""
            ).strip()

            status = request.form.get(
                "status", "active"
            ).strip().lower()

            # ---------------------------------------------
            # BASIC VALIDATION
            # ---------------------------------------------

            if not service_name:

                flash(
                    "Service name is required.",
                    "error"
                )

                return render_template(
                    "technician_edit_service.html",
                    service=service
                )

            if not category:

                flash(
                    "Category is required.",
                    "error"
                )

                return render_template(
                    "technician_edit_service.html",
                    service=service
                )

            if not service_charge:

                flash(
                    "Service charge is required.",
                    "error"
                )

                return render_template(
                    "technician_edit_service.html",
                    service=service
                )

            try:

                service_charge = float(service_charge)

            except ValueError:

                flash(
                    "Please enter a valid service charge.",
                    "error"
                )

                return render_template(
                    "technician_edit_service.html",
                    service=service
                )

            # =================================================
            # UPDATE DATABASE
            # =================================================

            cursor.execute(
                """
                UPDATE technician_services
                SET
                    service_name = %s,
                    category = %s,
                    description = %s,
                    service_charge = %s,
                    estimated_time = %s,
                    service_area = %s,
                    availability = %s,
                    status = %s
                WHERE id = %s
                  AND technician_id = %s
                """,
                (
                    service_name,
                    category,
                    description,
                    service_charge,
                    estimated_time,
                    service_area,
                    availability,
                    status,
                    service_id,
                    technician_id
                )
            )

            connection.commit()

            flash(
                "Service updated successfully.",
                "success"
            )

            return redirect(
                url_for("technician_my_services")
            )

        # =================================================
        # SHOW EDIT PAGE
        # =================================================

        return render_template(
            "technician_edit_service.html",
            service=service
        )

    # =====================================================
    # MYSQL ERROR
    # =====================================================

    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("TECHNICIAN EDIT SERVICE MYSQL ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to edit your service.",
            "error"
        )

        return redirect(
            url_for("technician_my_services")
        )

    # =====================================================
    # GENERAL ERROR
    # =====================================================

    except Exception as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("TECHNICIAN EDIT SERVICE ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to edit your service.",
            "error"
        )

        return redirect(
            url_for("technician_my_services")
        )

    # =====================================================
    # CLOSE DATABASE
    # =====================================================

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()
              
# =========================================================
# TECHNICIAN - VIEW SINGLE REPAIR REQUEST DETAILS
# =========================================================

@app.route(
    "/technician/repair-request/<int:request_id>",
    methods=["GET"]
)
def technician_repair_request_details(request_id):

    print("\n====================================")
    print("TECHNICIAN REPAIR REQUEST DETAILS OPEN")
    print("REQUEST ID :", request_id)
    print("SESSION :", dict(session))
    print("====================================")

    # =====================================================
    # LOGIN CHECK
    # =====================================================

    if "user_id" not in session:

        flash(
            "Please login to view repair request details.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    # =====================================================
    # TECHNICIAN ROLE CHECK
    # =====================================================

    if session.get(
        "role",
        ""
    ).strip().lower() != "technician":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    connection = None
    cursor = None

    try:

        # =================================================
        # DATABASE CONNECTION
        # =================================================

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        # =================================================
        # GET TECHNICIAN ID
        # =================================================

        cursor.execute(
            """
            SELECT
                id
            FROM technicians
            WHERE user_id = %s
            LIMIT 1
            """,
            (
                session["user_id"],
            )
        )

        technician = cursor.fetchone()

        print(
            "TECHNICIAN FOUND :",
            technician
        )

        # =================================================
        # TECHNICIAN NOT FOUND
        # =================================================

        if not technician:

            flash(
                "Technician profile was not found.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_repair_requests"
                )
            )

        technician_id = technician["id"]

        print(
            "TECHNICIAN ID :",
            technician_id
        )

        # =================================================
        # GET SINGLE REPAIR REQUEST
        # =================================================

        cursor.execute(
            """
            SELECT

                rr.id,
                rr.customer_id,
                rr.device_id,
                rr.technician_id,

                rr.service_name,
                rr.service_type,
                rr.problem_description,

                rr.preferred_date,
                rr.preferred_time,

                rr.service_address,
                rr.city,
                rr.pincode,

                rr.status,
                rr.service_progress,
                rr.requested_at,

                u.full_name AS customer_name,
                u.email AS customer_email,
                u.phone AS customer_phone,

                d.device_type,
                d.brand,
                d.model,
                d.serial_number

            FROM repair_requests rr

            LEFT JOIN customers c
                ON rr.customer_id = c.id
            LEFT JOIN users u
                ON c.user_id = u.id

            LEFT JOIN devices d
                ON rr.device_id = d.id

            WHERE rr.id = %s

            LIMIT 1
            """,
            (
                request_id,
            )
        )

        repair_request = cursor.fetchone()

        print(
            "REPAIR REQUEST FOUND :",
            repair_request
        )

        # =================================================
        # REQUEST NOT FOUND
        # =================================================

        if not repair_request:

            flash(
                "Repair request was not found.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_repair_requests"
                )
            )

        # =================================================
        # CHECK TECHNICIAN ACCESS
        # =================================================
        #
        # Pending request:
        # Technician can view it and accept/decline.
        #
        # Accepted / In Progress / Completed:
        # Only assigned technician can view it.
        #
        # Cancelled request:
        # Can still be viewed.
        # =================================================

        assigned_technician_id = (
            repair_request["technician_id"]
        )

        if assigned_technician_id != technician_id:

            flash(
                "You are not assigned to this repair request.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_repair_requests"
                )
            )

        # =================================================
        # OPEN DETAILS PAGE
        # =================================================

        return render_template(

            "technician_repair_request_details.html",

            repair=repair_request,

            technician_id=technician_id,

            full_name=session.get(
                "full_name",
                "Technician"
            ),

            email=session.get(
                "email",
                ""
            )
        )

    # =====================================================
    # MYSQL ERROR
    # =====================================================

    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print(
            "TECHNICIAN REQUEST DETAILS MYSQL ERROR"
        )
        print(error)
        print("====================================")

        flash(
            "Unable to load repair request details.",
            "error"
        )

        return redirect(
            url_for(
                "technician_repair_requests"
            )
        )

    # =====================================================
    # GENERAL ERROR
    # =====================================================

    except Exception as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print(
            "TECHNICIAN REQUEST DETAILS ERROR"
        )
        print(error)
        print("====================================")

        flash(
            "Unable to load repair request details.",
            "error"
        )

        return redirect(
            url_for(
                "technician_repair_requests"
            )
        )

    # =====================================================
    # CLOSE DATABASE
    # =====================================================

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()

# =========================================================
# TECHNICIAN - VIEW REVIEWS
# =========================================================

@app.route(
    "/technician/reviews",
    methods=["GET"]
)
def technician_reviews():

    print("\n====================================")
    print("TECHNICIAN REVIEWS OPEN")
    print("SESSION :", dict(session))
    print("====================================")

    # =====================================================
    # LOGIN CHECK
    # =====================================================

    if "user_id" not in session:

        flash(
            "Please login first.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    # =====================================================
    # TECHNICIAN ROLE CHECK
    # =====================================================

    if session.get(
        "role",
        ""
    ).strip().lower() != "technician":

        session.clear()

        flash(
            "Unauthorized access.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    connection = None
    cursor = None

    try:

        # =================================================
        # DATABASE CONNECTION
        # =================================================

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        # =================================================
        # GET TECHNICIAN ID
        # =================================================

        cursor.execute(
            """
            SELECT
                id
            FROM technicians
            WHERE user_id = %s
            LIMIT 1
            """,
            (
                session["user_id"],
            )
        )

        technician = cursor.fetchone()

        print(
            "TECHNICIAN FOUND :",
            technician
        )

        # =================================================
        # TECHNICIAN NOT FOUND
        # =================================================

        if not technician:

            flash(
                "Technician profile was not found.",
                "error"
            )

            return redirect(
                url_for(
                    "technician_dashboard"
                )
            )

        technician_id = technician["id"]

        print(
            "TECHNICIAN ID :",
            technician_id
        )

        # =================================================
        # GET CUSTOMER REVIEWS
        # =================================================

        cursor.execute(
            """
            SELECT

                sr.id AS review_id,

                sr.rating,
                sr.review_text,
                sr.created_at,

                u.full_name AS customer_name,

                rr.id AS repair_request_id,
                rr.service_name,
                rr.problem_description

            FROM service_reviews sr

            INNER JOIN repair_requests rr
                ON sr.repair_request_id = rr.id

            INNER JOIN customers c
                ON sr.customer_id = c.id
            INNER JOIN users u
                ON c.user_id = u.id

            WHERE rr.technician_id = %s

            ORDER BY
                sr.created_at DESC
            """,
            (
                technician_id,
            )
        )

        reviews = cursor.fetchall()

        print(
            "TOTAL TECHNICIAN REVIEWS :",
            len(reviews)
        )

        # =================================================
        # REVIEW COUNT
        # =================================================

        review_count = len(reviews)

        # =================================================
        # AVERAGE RATING
        # =================================================

        if review_count > 0:

            total_rating = sum(
                float(review["rating"])
                for review in reviews
            )

            average_rating = round(
                total_rating / review_count,
                1
            )

        else:

            average_rating = 0

        print(
            "AVERAGE RATING :",
            average_rating
        )

        # =================================================
        # OPEN REVIEWS PAGE
        # =================================================

        return render_template(
            "technician_reviews.html",

            reviews=reviews,

            review_count=review_count,

            average_rating=average_rating,

            full_name=session.get(
                "full_name",
                "Technician"
            ),

            email=session.get(
                "email",
                ""
            )
        )

    # =====================================================
    # MYSQL ERROR
    # =====================================================

    except mysql.connector.Error as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("TECHNICIAN REVIEWS MYSQL ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to load technician reviews.",
            "error"
        )

        return redirect(
            url_for(
                "technician_dashboard"
            )
        )

    # =====================================================
    # GENERAL ERROR
    # =====================================================

    except Exception as error:

        if connection:
            connection.rollback()

        print("\n====================================")
        print("TECHNICIAN REVIEWS ERROR")
        print(error)
        print("====================================")

        flash(
            "Unable to load technician reviews.",
            "error"
        )

        return redirect(
            url_for(
                "technician_dashboard"
            )
        )

    # =====================================================
    # CLOSE DATABASE
    # =====================================================

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()




   
# =========================================================
# FORGOT PASSWORD PAGE
# =========================================================

@app.route("/forgot-password")
def forgot_password():

    session.pop(
        "reset_user_id",
        None
    )

    session.pop(
        "reset_email",
        None
    )

    session.pop(
        "reset_role",
        None
    )

    session.pop(
        "reset_otp",
        None
    )

    session.pop(
        "reset_otp_expires",
        None
    )

    session.pop(
        "reset_verified",
        None
    )


    return render_template(
        "forgot_password.html"
    )


# =========================================================
# SEND RESET OTP
# =========================================================

@app.route(
    "/send-reset-otp",
    methods=["POST"]
)
def send_reset_otp():

    email = request.form.get(
        "email",
        ""
    ).strip().lower()

    role = request.form.get(
        "role",
        ""
    ).strip().lower()


    print("\n====================================")
    print("PASSWORD RESET OTP REQUEST")
    print("EMAIL :", email)
    print("ROLE  :", role)
    print("====================================")


    if not email:

        return jsonify({
            "success": False,
            "message": "Please enter your email address."
        })


    if role not in [
        "customer",
        "technician"
    ]:

        return jsonify({
            "success": False,
            "message": "Please select Customer or Technician."
        })


    connection = None
    cursor = None


    try:

        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )


        # FIND USER

        cursor.execute(
            """
            SELECT
                id,
                full_name,
                email,
                role
            FROM users
            WHERE LOWER(TRIM(email)) = %s
            AND LOWER(TRIM(role)) = %s
            LIMIT 1
            """,
            (
                email,
                role
            )
        )


        user = cursor.fetchone()


        if not user:

            return jsonify({
                "success": False,
                "message":
                    "No account found with this email and account type."
            })


        # GENERATE OTP

        otp = str(
            random.randint(
                100000,
                999999
            )
        )


        # OTP VALID FOR 10 MINUTES

        expires_at = (
            datetime.now()
            + timedelta(
                minutes=10
            )
        )


        # CHECK DATABASE COLUMNS

        cursor.execute(
            "SHOW COLUMNS FROM password_resets"
        )

        columns = cursor.fetchall()

        column_names = {
            column["Field"]
            for column in columns
        }


        # DELETE OLD OTP

        cursor.execute(
            """
            DELETE FROM password_resets
            WHERE user_id = %s
            """,
            (
                user["id"],
            )
        )


        # SAVE OTP

        if (
            "otp" in column_names
            and
            "verified" in column_names
        ):

            cursor.execute(
                """
                INSERT INTO password_resets
                (
                    user_id,
                    otp,
                    expires_at,
                    verified
                )
                VALUES
                (
                    %s,
                    %s,
                    %s,
                    FALSE
                )
                """,
                (
                    user["id"],
                    otp,
                    expires_at
                )
            )

        elif (
            "reset_token" in column_names
            and
            "used" in column_names
        ):

            cursor.execute(
                """
                INSERT INTO password_resets
                (
                    user_id,
                    reset_token,
                    expires_at,
                    used
                )
                VALUES
                (
                    %s,
                    %s,
                    %s,
                    FALSE
                )
                """,
                (
                    user["id"],
                    otp,
                    expires_at
                )
            )

        else:

            raise RuntimeError(
                "password_resets table structure is not supported."
            )


        # SEND OTP TO EMAIL

        send_password_reset_email(
            user["email"],
            user["full_name"],
            otp,
            user["role"],
            expires_at
        )


        # SAVE DATABASE

        connection.commit()


        # SAVE SESSION

        session["reset_user_id"] = user["id"]

        session["reset_email"] = user["email"]

        session["reset_role"] = user["role"]

        session["reset_otp"] = otp

        session["reset_otp_expires"] = (
            expires_at.isoformat()
        )

        session["reset_verified"] = False


        # DO NOT SHOW ACTUAL OTP IN TERMINAL

        print(
            "PASSWORD RESET OTP SENT TO REGISTERED EMAIL"
        )

        print(
            "EMAIL :",
            user["email"]
        )

        print(
            "ROLE :",
            user["role"]
        )

        print(
            "OTP : [HIDDEN]"
        )


        return jsonify({
            "success": True,
            "message":
                "OTP sent successfully to your registered email."
        })


    except Exception as e:

        if connection:

            connection.rollback()


        print(
            "PASSWORD RESET EMAIL ERROR:",
            str(e)
        )


        return jsonify({
            "success": False,
            "message":
                "Unable to send OTP email. "
                "Please check your email configuration."
        })


    finally:

        if cursor:

            cursor.close()

        if connection:

            connection.close()

# =========================================================
# VERIFY RESET OTP
# =========================================================

@app.route(
    "/verify-reset-otp",
    methods=["POST"]
)
def verify_reset_otp():

    otp = request.form.get(
        "otp",
        ""
    ).strip()


    reset_user_id = session.get(
        "reset_user_id"
    )

    reset_email = session.get(
        "reset_email"
    )

    reset_role = session.get(
        "reset_role"
    )

    saved_otp = session.get(
        "reset_otp"
    )

    otp_expires = session.get(
        "reset_otp_expires"
    )


    print("\n====================================")
    print("VERIFY RESET OTP")
    print("OTP : [HIDDEN]")
    print("SESSION USER ID :", reset_user_id)
    print("SESSION EMAIL :", reset_email)
    print("SESSION ROLE :", reset_role)
    print("====================================")


    if not otp:

        return jsonify({
            "success": False,
            "message": "Please enter the OTP."
        })


    if not otp.isdigit():

        return jsonify({
            "success": False,
            "message": "OTP must contain numbers only."
        })


    if len(otp) != 6:

        return jsonify({
            "success": False,
            "message": "OTP must contain exactly 6 digits."
        })


    if not reset_user_id:

        return jsonify({
            "success": False,
            "message": "Reset session expired. Please request a new OTP."
        })


    if not saved_otp:

        return jsonify({
            "success": False,
            "message": "OTP not found. Please request a new OTP."
        })


    if otp_expires:

        try:

            expiry_time = datetime.fromisoformat(
                otp_expires
            )


            if datetime.now() > expiry_time:

                session.pop(
                    "reset_otp",
                    None
                )

                session.pop(
                    "reset_otp_expires",
                    None
                )

                session.pop(
                    "reset_verified",
                    None
                )


                return jsonify({
                    "success": False,
                    "message": "OTP has expired. Please request a new OTP."
                })


        except Exception as error:

            print(
                "OTP EXPIRY CHECK ERROR:",
                error
            )


    if str(otp) != str(saved_otp):

        return jsonify({
            "success": False,
            "message": "Invalid OTP. Please enter the correct 6-digit OTP."
        })


    session["reset_verified"] = True


    session.pop(
        "reset_otp",
        None
    )

    session.pop(
        "reset_otp_expires",
        None
    )


    print("\n====================================")
    print("OTP VERIFIED SUCCESSFULLY")
    print("RESET USER ID :", reset_user_id)
    print("EMAIL :", reset_email)
    print("ROLE :", reset_role)
    print("====================================")


    return jsonify({
        "success": True,
        "message": "OTP verified successfully."
    })


# =========================================================
# RESET PASSWORD
# =========================================================

@app.route(
    "/reset-password",
    methods=["POST"]
)
def reset_password():

    new_password = request.form.get(
        "new_password",
        ""
    ).strip()

    confirm_password = request.form.get(
        "confirm_password",
        ""
    ).strip()


    reset_user_id = session.get(
        "reset_user_id"
    )


    print("\n====================================")
    print("RESET PASSWORD REQUEST")
    print("RESET USER ID :", reset_user_id)
    print("RESET EMAIL :", session.get("reset_email"))
    print("RESET ROLE :", session.get("reset_role"))
    print("RESET VERIFIED :", session.get("reset_verified"))
    print("====================================")


    if not reset_user_id:

        return jsonify({
            "success": False,
            "message": "Reset session expired. Please start Forgot Password again."
        })


    if not session.get(
        "reset_verified"
    ):

        return jsonify({
            "success": False,
            "message": "Please verify the OTP first."
        })


    if not new_password:

        return jsonify({
            "success": False,
            "message": "Please enter a new password."
        })


    if not confirm_password:

        return jsonify({
            "success": False,
            "message": "Please confirm your new password."
        })


    if new_password != confirm_password:

        return jsonify({
            "success": False,
            "message": "Passwords do not match."
        })


    if len(new_password) < 6:

        return jsonify({
            "success": False,
            "message": "Password must contain at least 6 characters."
        })


    connection = None
    cursor = None


    try:

        connection = get_db_connection()

        cursor = connection.cursor()


        password_hash = generate_password_hash(
            new_password
        )


        cursor.execute(
            """
            UPDATE users
            SET password_hash = %s
            WHERE id = %s
            LIMIT 1
            """,
            (
                password_hash,
                reset_user_id
            )
        )


        if cursor.rowcount == 0:

            connection.rollback()


            return jsonify({
                "success": False,
                "message": "User account could not be found."
            })


        cursor.execute(
            """
            UPDATE password_resets
            SET verified = TRUE
            WHERE user_id = %s
            """,
            (
                reset_user_id,
            )
        )


        connection.commit()


        print("\n====================================")
        print("PASSWORD RESET SUCCESS")
        print("USER ID :", reset_user_id)
        print("EMAIL :", session.get("reset_email"))
        print("ROLE :", session.get("reset_role"))
        print("====================================")


        session.pop(
            "reset_user_id",
            None
        )

        session.pop(
            "reset_email",
            None
        )

        session.pop(
            "reset_role",
            None
        )

        session.pop(
            "reset_verified",
            None
        )

        session.pop(
            "reset_otp",
            None
        )

        session.pop(
            "reset_otp_expires",
            None
        )


        return jsonify({
            "success": True,
            "message": "Password reset successfully."
        })


    except mysql.connector.Error as error:

        if connection:
            connection.rollback()


        print("\n====================================")
        print("RESET PASSWORD DATABASE ERROR")
        print(error)
        print("====================================")


        return jsonify({
            "success": False,
            "message": "Database error while resetting password."
        })


    except Exception as error:

        if connection:
            connection.rollback()


        print("\n====================================")
        print("RESET PASSWORD ERROR")
        print(error)
        print("====================================")


        return jsonify({
            "success": False,
            "message": "Unable to reset password."
        })


    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()


# =========================================================
# LOGOUT
# =========================================================

@app.route("/logout")
def logout():

    # -----------------------------------------------------
    # CLEAR COMPLETE LOGIN SESSION
    # -----------------------------------------------------

    session.clear()

    # -----------------------------------------------------
    # SHOW LOGOUT MESSAGE
    # -----------------------------------------------------

    flash(
        "You have been logged out successfully.",
        "success"
    )

    # -----------------------------------------------------
    # GO BACK TO LOGIN PAGE
    # -----------------------------------------------------

    response = redirect(
        url_for("login")
    )

    # -----------------------------------------------------
    # PREVENT BROWSER FROM SHOWING OLD PROTECTED PAGES
    # AFTER LOGOUT
    # -----------------------------------------------------

    response.headers["Cache-Control"] = (
        "no-store, no-cache, must-revalidate, max-age=0"
    )

    response.headers["Pragma"] = "no-cache"

    response.headers["Expires"] = "0"

    return response


# =========================================================
# OPEN BROWSER
# =========================================================

def open_browser():

    webbrowser.open_new(
        "http://127.0.0.1:5000/"
    )


# =========================================================
# RUN APPLICATION
# =========================================================

if __name__ == "__main__":

    # Create registration OTP table before starting Flask.
    ensure_registration_otp_table()

    Timer(
        1,
        open_browser
    ).start()


    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )