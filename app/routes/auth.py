from flask import Blueprint, render_template, request, redirect, url_for, session, flash, current_app
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime
from app.db import get_db
from app.services.security import check_rate_limit, is_valid_email, get_or_create_csrf_token
from app.services.otp_service import (
    issue_user_otp,
    verify_user_otp,
    clear_pending_otp,
    get_otp_cooldown_remaining,
)
from app.services.email_service import (
    send_verification_email_detailed,
    STATUS_SMTP_ACCEPTED,
    STATUS_RESEND_ACCEPTED,
    STATUS_TEST_OUTBOX,
    STATUS_NOT_CONFIGURED,
    STATUS_DELIVERY_FAILED,
)

auth_bp = Blueprint("auth", __name__)


def _dispatch_otp_and_redirect(db, user_id: int, email: str, name: str, event: str = "initial"):
    """
    Generates an OTP and attempts real email delivery (or test outbox when TESTING=True).
    If delivery fails, clears the undelivered OTP/cooldown and records the exact failure status
    so the verification UI never displays a false success message.
    """
    secret_key = current_app.config.get("SECRET_KEY", "")
    force_issue = event in ("initial", "resent")
    otp, otp_err = issue_user_otp(db, user_id, email, secret_key=secret_key, force=force_issue)
    session["pending_verification_email"] = email

    if not otp:
        session["otp_delivery_status"] = "cooldown"
        session["otp_delivery_error"] = otp_err
        params = {"email": email, event: "1", "delivery": "cooldown"}
        return redirect(url_for("auth.verify_otp", **params))

    delivery = send_verification_email_detailed(email, name, otp)
    if not delivery["success"]:
        clear_pending_otp(db, user_id)
        session["otp_delivery_error"] = delivery["message"]
    else:
        session.pop("otp_delivery_error", None)

    session["otp_delivery_status"] = delivery["status"]
    params = {"email": email, event: "1", "delivery": delivery["status"]}
    return redirect(url_for("auth.verify_otp", **params))


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if session.get("user_id"):
        return redirect(url_for("dashboard.dashboard_view"))

    error = None
    success_msg = request.args.get("verified_msg")
    pending_email = request.args.get("email")

    if request.method == "POST":
        allowed, retry_after = check_rate_limit("auth_login", max_requests=15, window_seconds=300)
        if not allowed:
            error = f"Too many login attempts. Please wait {retry_after} seconds and try again."
            return render_template("auth.html", mode="login", error=error), 429

        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not email or not password:
            error = "Please enter both your email address and password."
        else:
            db = get_db()
            user = db.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
            if user and check_password_hash(user["password_hash"], password):
                # Check email verification status
                is_verified = bool(user["email_verified"]) if "email_verified" in user.keys() else True
                if not is_verified:
                    return _dispatch_otp_and_redirect(db, user["id"], email, user["name"], event="unverified")

                session.clear()
                session["user_id"] = user["id"]
                session["user_name"] = user["name"]
                session["user_role"] = user["role"]
                get_or_create_csrf_token()
                return redirect(url_for("dashboard.dashboard_view"))

            error = "Invalid email or password. Please try again."

    return render_template(
        "auth.html",
        mode="login",
        error=error,
        success_msg=success_msg,
        pending_email=pending_email
    )


@auth_bp.route("/signup", methods=["GET", "POST"])
def signup():
    if session.get("user_id"):
        return redirect(url_for("dashboard.dashboard_view"))

    error = None
    if request.method == "POST":
        allowed, retry_after = check_rate_limit("auth_signup", max_requests=10, window_seconds=600)
        if not allowed:
            error = f"Too many signup attempts. Please wait {retry_after} seconds and try again."
            return render_template("auth.html", mode="signup", error=error), 429

        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        course = request.form.get("course", "").strip() or "Computer Science"
        year = request.form.get("year", "").strip() or "3rd Year"
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")

        if not name or not email or not password or not confirm:
            error = "Please fill in all required fields."
        elif len(name) < 2 or len(name) > 120:
            error = "Full name must be between 2 and 120 characters."
        elif not is_valid_email(email):
            error = "Please provide a valid personal (e.g. Gmail, Outlook, Yahoo) or university (.edu, .ac.in) email address."
        elif len(password) < 6 or len(password) > 128:
            error = "Password must be between 6 and 128 characters long."
        elif password != confirm:
            error = "Passwords do not match. Please re-enter."
        else:
            db = get_db()
            existing = db.execute("SELECT id, name, email, email_verified FROM users WHERE email = ?", (email,)).fetchone()

            secret_key = current_app.config.get("SECRET_KEY", "")

            if existing:
                is_verified = bool(existing["email_verified"]) if "email_verified" in existing.keys() else True
                if is_verified:
                    error = "An account with this email address already exists and is verified. Please log in instead."
                else:
                    # Account previously registered but unverified. Update details and issue fresh OTP
                    db.execute("""
                        UPDATE users
                        SET name = ?,
                            password_hash = ?,
                            course = ?,
                            year = ?
                        WHERE id = ?
                    """, (name, generate_password_hash(password), course[:100], year[:50], existing["id"]))
                    db.commit()

                    return _dispatch_otp_and_redirect(db, existing["id"], email, name, event="resent")
            else:
                # Fresh registration: create user with email_verified = 0
                now_str = datetime.now().isoformat(timespec="seconds")
                cur = db.execute("""
                    INSERT INTO users (name, email, password_hash, role, bio, course, year, skill_points, email_verified, created_at)
                    VALUES (?, ?, ?, 'student', '', ?, ?, 0, 0, ?)
                """, (name, email, generate_password_hash(password), course[:100], year[:50], now_str))
                db.commit()
                new_user_id = cur.lastrowid

                return _dispatch_otp_and_redirect(db, new_user_id, email, name, event="initial")

    return render_template("auth.html", mode="signup", error=error)


@auth_bp.route("/verify-otp", methods=["GET", "POST"])
def verify_otp():
    if session.get("user_id"):
        return redirect(url_for("dashboard.dashboard_view"))

    db = get_db()
    email = request.args.get("email") or request.form.get("email") or session.get("pending_verification_email")
    if not email:
        return redirect(url_for("auth.signup"))

    email = email.strip().lower()
    user = db.execute("SELECT id, name, email, email_verified FROM users WHERE email = ?", (email,)).fetchone()
    if not user:
        return redirect(url_for("auth.signup"))

    # Already verified check
    is_verified = bool(user["email_verified"]) if "email_verified" in user.keys() else False
    if is_verified:
        return redirect(url_for("auth.login", verified_msg="Your email is already verified. Please sign in."))

    delivery_status = session.pop("otp_delivery_status", None) or request.args.get("delivery", "")
    delivery_error = session.pop("otp_delivery_error", None)

    error = None
    warning_msg = None
    info_msg = None
    message = None

    if delivery_status == STATUS_NOT_CONFIGURED:
        warning_msg = delivery_error or (
            "Email delivery provider is not configured. Please configure SMTP settings before requesting an OTP."
        )
    elif delivery_status == STATUS_DELIVERY_FAILED:
        error = delivery_error or "Verification email could not be delivered by the mail server. Please review SMTP settings or retry."
    elif delivery_status == "cooldown":
        warning_msg = f"Please verify your email address before signing in. {delivery_error or 'Please wait before requesting another code.'}"
    elif delivery_status == STATUS_TEST_OUTBOX:
        info_msg = (
            "Development test-outbox mode: verification code was captured in the local test outbox "
            "(not transmitted to a real email inbox)."
        )
    elif delivery_status in (STATUS_SMTP_ACCEPTED, STATUS_RESEND_ACCEPTED):
        if request.args.get("unverified") == "1":
            warning_msg = "Your account email is not verified yet."
        if request.args.get("resent") == "1":
            message = f"A fresh 6-digit verification code has been submitted to {email} via our mail server. Please check your inbox and spam folder."
        else:
            message = f"A 6-digit verification code has been submitted to {email} via our mail server. Please check your inbox and spam folder."
    elif request.args.get("unverified") == "1":
        warning_msg = "Please verify your email address before signing in."

    cooldown_remaining = get_otp_cooldown_remaining(db, email)

    if request.method == "POST":
        allowed, retry_after = check_rate_limit("auth_verify_otp", max_requests=20, window_seconds=300)
        if not allowed:
            error = f"Too many verification attempts. Please wait {retry_after} seconds and try again."
            return render_template(
                "verify_otp.html",
                email=email,
                error=error,
                message=None,
                info_msg=None,
                warning_msg=None,
                cooldown_remaining=cooldown_remaining
            ), 429

        # Handle either a single 'otp' input or 6 individual digit inputs ('digit_1'..'digit_6')
        raw_otp = request.form.get("otp", "").strip()
        if not raw_otp:
            digits = [request.form.get(f"digit_{i}", "") for i in range(1, 7)]
            raw_otp = "".join(digits).strip()

        secret_key = current_app.config.get("SECRET_KEY", "")
        success, status_msg = verify_user_otp(db, email, raw_otp, secret_key=secret_key)

        if success:
            session.pop("pending_verification_email", None)
            session.pop("otp_delivery_error", None)
            session.pop("otp_delivery_status", None)
            return redirect(url_for("auth.login", verified_msg="Email verified successfully! You may now sign in."))
        else:
            error = status_msg
            cooldown_remaining = get_otp_cooldown_remaining(db, email)
            return render_template(
                "verify_otp.html",
                email=email,
                error=error,
                message=None,
                info_msg=None,
                warning_msg=None,
                cooldown_remaining=cooldown_remaining
            ), 400

    return render_template(
        "verify_otp.html",
        email=email,
        error=error,
        message=message,
        info_msg=info_msg,
        warning_msg=warning_msg,
        cooldown_remaining=cooldown_remaining
    )


@auth_bp.route("/resend-otp", methods=["POST"])
def resend_otp():
    if session.get("user_id"):
        return redirect(url_for("dashboard.dashboard_view"))

    allowed, retry_after = check_rate_limit("auth_resend_otp", max_requests=6, window_seconds=300)
    email = (request.form.get("email") or session.get("pending_verification_email") or "").strip().lower()

    if not email:
        return redirect(url_for("auth.signup"))

    if not allowed:
        return render_template(
            "verify_otp.html",
            email=email,
            error=f"Too many resend requests. Please wait {retry_after} seconds and try again.",
            message=None,
            info_msg=None,
            warning_msg=None,
            cooldown_remaining=retry_after
        ), 429

    db = get_db()
    user = db.execute("SELECT id, name, email, email_verified FROM users WHERE email = ?", (email,)).fetchone()
    if not user:
        return redirect(url_for("auth.signup"))

    is_verified = bool(user["email_verified"]) if "email_verified" in user.keys() else False
    if is_verified:
        return redirect(url_for("auth.login", verified_msg="Your email is already verified. Please sign in."))

    secret_key = current_app.config.get("SECRET_KEY", "")
    otp, err = issue_user_otp(db, user["id"], email, secret_key=secret_key, force=False)

    if err:
        cooldown_remaining = get_otp_cooldown_remaining(db, email)
        return render_template(
            "verify_otp.html",
            email=email,
            error=err,
            message=None,
            info_msg=None,
            warning_msg=None,
            cooldown_remaining=cooldown_remaining
        ), 429

    # Dispatch email using strict status verification
    delivery = send_verification_email_detailed(email, user["name"], otp)

    if not delivery["success"]:
        clear_pending_otp(db, user["id"])
        is_unconfigured = delivery["status"] == STATUS_NOT_CONFIGURED
        return render_template(
            "verify_otp.html",
            email=email,
            error=None if is_unconfigured else delivery["message"],
            warning_msg=delivery["message"] if is_unconfigured else None,
            info_msg=None,
            message=None,
            cooldown_remaining=0
        ), 503 if is_unconfigured else 502

    cooldown_remaining = get_otp_cooldown_remaining(db, email)

    if delivery["status"] == STATUS_TEST_OUTBOX:
        return render_template(
            "verify_otp.html",
            email=email,
            error=None,
            warning_msg=None,
            info_msg=(
                "Development test outbox: a fresh 6-digit verification code has been dispatched "
                "to the local test outbox (not sent to a real inbox)."
            ),
            message=None,
            cooldown_remaining=cooldown_remaining
        )

    return render_template(
        "verify_otp.html",
        email=email,
        error=None,
        warning_msg=None,
        info_msg=None,
        message=f"A fresh 6-digit verification code has been submitted to {email} via our mail server. Please check your inbox and spam folder.",
        cooldown_remaining=cooldown_remaining
    )


@auth_bp.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("auth.login"))
