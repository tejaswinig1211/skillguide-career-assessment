from unittest.mock import patch, MagicMock
import smtplib
import socket
import unittest
import os
import tempfile
import time
from datetime import datetime, timedelta
from app import create_app
from app.config import load_dotenv_file
from app.db import init_db, get_direct_db
from app.services.otp_service import (
    generate_secure_otp,
    hash_otp,
    verify_otp_hash,
    issue_user_otp,
    verify_user_otp,
    get_otp_cooldown_remaining,
    OTP_VALIDITY_SECONDS,
    MAX_OTP_ATTEMPTS
)
from app.services.email_service import (
    get_test_outbox,
    clear_test_outbox,
    send_verification_email,
    send_verification_email_detailed,
    send_otp_via_smtp,
    STATUS_SMTP_ACCEPTED,
    STATUS_TEST_OUTBOX,
    STATUS_NOT_CONFIGURED,
    STATUS_DELIVERY_FAILED,
    OTP_EMAIL_SUBJECT,
)


class OTPAuthenticationTestCase(unittest.TestCase):
    def setUp(self):
        self.temp_db_fd, self.temp_db_path = tempfile.mkstemp(suffix=".db")
        self.app = create_app({
            "TESTING": True,
            "DATABASE": self.temp_db_path,
            "SECRET_KEY": "test-otp-secret-key-2026"
        })
        self.client = self.app.test_client()

        with self.app.app_context():
            init_db(self.temp_db_path)
        clear_test_outbox()

    def tearDown(self):
        clear_test_outbox()
        os.close(self.temp_db_fd)
        if os.path.exists(self.temp_db_path):
            try:
                os.remove(self.temp_db_path)
            except PermissionError:
                pass

    # 1. Test Personal Email Registration (Gmail, Outlook, Yahoo)
    def test_personal_email_registration(self):
        clear_test_outbox()
        res = self.client.post("/signup", data={
            "name": "Alex Morgan",
            "email": "alex.morgan@gmail.com",
            "password": "password123",
            "confirm_password": "password123",
            "course": "Computer Science",
            "year": "3rd Year"
        }, follow_redirects=False)

        # Redirects to /verify-otp
        self.assertEqual(res.status_code, 302)
        self.assertIn("/verify-otp", res.headers["Location"])
        self.assertIn("alex.morgan@gmail.com", res.headers["Location"])

        # Check DB: user exists but is unverified
        conn = get_direct_db(self.temp_db_path)
        user = conn.execute("SELECT * FROM users WHERE email = 'alex.morgan@gmail.com'").fetchone()
        self.assertIsNotNone(user)
        self.assertEqual(user["email_verified"], 0)
        self.assertTrue(user["otp_hash"])
        self.assertNotEqual(user["otp_hash"], "")

        # Check Email outbox
        outbox = get_test_outbox()
        self.assertEqual(len(outbox), 1)
        self.assertEqual(outbox[0]["to"], "alex.morgan@gmail.com")
        self.assertEqual(len(outbox[0]["otp"]), 6)
        self.assertTrue(outbox[0]["otp"].isdigit())

    # 2. Test College / University Email Registration
    def test_college_email_registration(self):
        clear_test_outbox()
        res = self.client.post("/signup", data={
            "name": "Sarah Chen",
            "email": "sarah.chen@university.edu",
            "password": "password123",
            "confirm_password": "password123",
            "course": "Information Technology",
            "year": "4th Year"
        }, follow_redirects=False)

        self.assertEqual(res.status_code, 302)
        self.assertIn("/verify-otp", res.headers["Location"])

        # College emails are not automatically trusted without OTP
        conn = get_direct_db(self.temp_db_path)
        user = conn.execute("SELECT * FROM users WHERE email = 'sarah.chen@university.edu'").fetchone()
        self.assertIsNotNone(user)
        self.assertEqual(user["email_verified"], 0)

        outbox = get_test_outbox()
        self.assertEqual(len(outbox), 1)
        self.assertEqual(outbox[0]["to"], "sarah.chen@university.edu")

    # 3. Test Invalid Email Rejection
    def test_invalid_email_format(self):
        invalid_emails = ["not-an-email", "@missing-user.com", "user@", "user space@gmail.com"]
        for bad_email in invalid_emails:
            res = self.client.post("/signup", data={
                "name": "Invalid Tester",
                "email": bad_email,
                "password": "password123",
                "confirm_password": "password123"
            }, follow_redirects=True)
            self.assertEqual(res.status_code, 200)
            self.assertIn(b"Please provide a valid personal", res.data)

    # 4. Test Duplicate Email Registration
    def test_duplicate_email_registration(self):
        # Register and verify first student
        self.client.post("/signup", data={
            "name": "Original User",
            "email": "orig@test.com",
            "password": "password123",
            "confirm_password": "password123"
        }, follow_redirects=True)

        otp = get_test_outbox()[-1]["otp"]
        self.client.post("/verify-otp", data={"email": "orig@test.com", "otp": otp}, follow_redirects=True)

        # Attempt to register again with same verified email
        res_dup = self.client.post("/signup", data={
            "name": "Duplicate Imposter",
            "email": "orig@test.com",
            "password": "password999",
            "confirm_password": "password999"
        }, follow_redirects=True)
        self.assertEqual(res_dup.status_code, 200)
        self.assertIn(b"already exists and is verified", res_dup.data)

    # 5. Test Correct OTP Verification & Account Activation
    def test_correct_otp_verification(self):
        clear_test_outbox()
        self.client.post("/signup", data={
            "name": "Verify Me",
            "email": "verify@test.edu",
            "password": "mypassword",
            "confirm_password": "mypassword"
        }, follow_redirects=True)

        otp = get_test_outbox()[-1]["otp"]

        # Submit correct OTP
        res_verify = self.client.post("/verify-otp", data={
            "email": "verify@test.edu",
            "otp": otp
        }, follow_redirects=False)

        self.assertEqual(res_verify.status_code, 302)
        self.assertIn("/login", res_verify.headers["Location"])

        # Check DB status: verified = 1, OTP hash wiped
        conn = get_direct_db(self.temp_db_path)
        user = conn.execute("SELECT email_verified, otp_hash, email_verified_at FROM users WHERE email = 'verify@test.edu'").fetchone()
        self.assertEqual(user["email_verified"], 1)
        self.assertEqual(user["otp_hash"], "")
        self.assertTrue(user["email_verified_at"])

    # 6. Test Incorrect OTP Verification & Decrementing Attempts
    def test_incorrect_otp_verification(self):
        clear_test_outbox()
        self.client.post("/signup", data={
            "name": "Wrong OTP Tester",
            "email": "wrong_otp@test.edu",
            "password": "mypassword",
            "confirm_password": "mypassword"
        }, follow_redirects=True)

        # Submit incorrect OTP
        res = self.client.post("/verify-otp", data={
            "email": "wrong_otp@test.edu",
            "otp": "000000"
        }, follow_redirects=True)

        self.assertEqual(res.status_code, 400)
        self.assertIn(b"Invalid verification code", res.data)
        self.assertIn(b"attempt(s) remaining", res.data)

        # Check attempt count incremented in DB
        conn = get_direct_db(self.temp_db_path)
        user = conn.execute("SELECT otp_attempts, email_verified FROM users WHERE email = 'wrong_otp@test.edu'").fetchone()
        self.assertEqual(user["otp_attempts"], 1)
        self.assertEqual(user["email_verified"], 0)

    # 7. Test Expired OTP
    def test_expired_otp(self):
        clear_test_outbox()
        self.client.post("/signup", data={
            "name": "Expire Student",
            "email": "expire@test.edu",
            "password": "mypassword",
            "confirm_password": "mypassword"
        }, follow_redirects=True)

        otp = get_test_outbox()[-1]["otp"]

        # Fast-forward otp_expires_at in database to 10 minutes ago
        past_time = (datetime.now() - timedelta(minutes=10)).isoformat(timespec="seconds")
        conn = get_direct_db(self.temp_db_path)
        conn.execute("UPDATE users SET otp_expires_at = ? WHERE email = 'expire@test.edu'", (past_time,))
        conn.commit()

        # Submit expired OTP
        res = self.client.post("/verify-otp", data={
            "email": "expire@test.edu",
            "otp": otp
        }, follow_redirects=True)

        self.assertEqual(res.status_code, 400)
        self.assertIn(b"expired", res.data)

    # 8. Test OTP Attempt Limits (Locking after 5 failed attempts)
    def test_otp_attempt_limits(self):
        clear_test_outbox()
        self.client.post("/signup", data={
            "name": "Brute Force Tester",
            "email": "brute@test.edu",
            "password": "mypassword",
            "confirm_password": "mypassword"
        }, follow_redirects=True)

        correct_otp = get_test_outbox()[-1]["otp"]

        # Fail 5 times
        for i in range(5):
            res = self.client.post("/verify-otp", data={
                "email": "brute@test.edu",
                "otp": f"99999{i}"
            }, follow_redirects=True)
            self.assertEqual(res.status_code, 400)

        # 6th attempt with correct OTP must now be rejected because attempts are exhausted
        res_locked = self.client.post("/verify-otp", data={
            "email": "brute@test.edu",
            "otp": correct_otp
        }, follow_redirects=True)

        self.assertEqual(res_locked.status_code, 400)
        self.assertIn(b"Maximum verification attempts exceeded", res_locked.data)

    # 9. Test Resend OTP Cooldown & Invalidation of Prior OTP
    def test_resend_otp_cooldown_and_invalidation(self):
        clear_test_outbox()
        self.client.post("/signup", data={
            "name": "Resend Tester",
            "email": "resend@test.edu",
            "password": "mypassword",
            "confirm_password": "mypassword"
        }, follow_redirects=True)

        first_otp = get_test_outbox()[-1]["otp"]

        # Attempt to resend immediately (before 60s cooldown)
        res_too_soon = self.client.post("/resend-otp", data={"email": "resend@test.edu"}, follow_redirects=True)
        self.assertEqual(res_too_soon.status_code, 429)
        self.assertIn(b"Please wait", res_too_soon.data)

        # Fast-forward cooldown in DB
        past_cooldown = (datetime.now() - timedelta(seconds=70)).isoformat(timespec="seconds")
        conn = get_direct_db(self.temp_db_path)
        conn.execute("UPDATE users SET otp_resend_after = ? WHERE email = 'resend@test.edu'", (past_cooldown,))
        conn.commit()

        # Resend OTP now succeeds
        res_resend = self.client.post("/resend-otp", data={"email": "resend@test.edu"}, follow_redirects=True)
        self.assertEqual(res_resend.status_code, 200)
        self.assertIn(b"fresh 6-digit verification code has been dispatched", res_resend.data)

        # Fresh OTP is generated
        second_otp = get_test_outbox()[-1]["otp"]

        # Former OTP is now invalid (invalidation of previously issued OTPs)
        res_old = self.client.post("/verify-otp", data={
            "email": "resend@test.edu",
            "otp": first_otp
        }, follow_redirects=True)
        self.assertEqual(res_old.status_code, 400)
        self.assertIn(b"Invalid verification code", res_old.data)

        # New OTP succeeds
        res_new = self.client.post("/verify-otp", data={
            "email": "resend@test.edu",
            "otp": second_otp
        }, follow_redirects=False)
        self.assertEqual(res_new.status_code, 302)

    # 10. Test Unverified Login Rejection
    def test_unverified_login_rejected(self):
        clear_test_outbox()
        self.client.post("/signup", data={
            "name": "Unverified Student",
            "email": "unverified@test.edu",
            "password": "password123",
            "confirm_password": "password123"
        }, follow_redirects=True)

        # Try to log in directly without verifying OTP
        res_login = self.client.post("/login", data={
            "email": "unverified@test.edu",
            "password": "password123"
        }, follow_redirects=False)

        # Redirects to /verify-otp with unverified flag
        self.assertEqual(res_login.status_code, 302)
        self.assertIn("/verify-otp", res_login.headers["Location"])

        # Dashboard remains inaccessible
        res_dash = self.client.get("/dashboard")
        self.assertEqual(res_dash.status_code, 302)

    # 11. Test Verified Login Success
    def test_verified_login_success(self):
        clear_test_outbox()
        self.client.post("/signup", data={
            "name": "Verified Student",
            "email": "verified@test.edu",
            "password": "password123",
            "confirm_password": "password123"
        }, follow_redirects=True)

        otp = get_test_outbox()[-1]["otp"]
        self.client.post("/verify-otp", data={"email": "verified@test.edu", "otp": otp}, follow_redirects=True)

        # Login now succeeds
        res_login = self.client.post("/login", data={
            "email": "verified@test.edu",
            "password": "password123"
        }, follow_redirects=True)

        self.assertEqual(res_login.status_code, 200)
        self.assertIn(b"Welcome back, Verified Student", res_login.data)

    # 12. Test Security: Plaintext OTP and Hash Never Leaked
    def test_otp_security_and_non_exposure(self):
        clear_test_outbox()
        res_signup = self.client.post("/signup", data={
            "name": "Security Student",
            "email": "sec@test.edu",
            "password": "password123",
            "confirm_password": "password123"
        }, follow_redirects=True)

        otp = get_test_outbox()[-1]["otp"]
        # OTP is not in HTML response of signup or verify page
        self.assertNotIn(otp.encode(), res_signup.data)

        conn = get_direct_db(self.temp_db_path)
        user = conn.execute("SELECT otp_hash FROM users WHERE email = 'sec@test.edu'").fetchone()
        stored_hash = user["otp_hash"]
        self.assertNotIn(stored_hash.encode(), res_signup.data)

    # 13. Test Multiple Users & Data Isolation
    def test_multi_user_isolation(self):
        clear_test_outbox()
        # Register User A
        self.client.post("/signup", data={
            "name": "User Alpha",
            "email": "alpha@test.edu",
            "password": "password123",
            "confirm_password": "password123"
        }, follow_redirects=True)
        otp_a = get_test_outbox()[-1]["otp"]

        # Register User B
        self.client.post("/signup", data={
            "name": "User Beta",
            "email": "beta@test.edu",
            "password": "password123",
            "confirm_password": "password123"
        }, follow_redirects=True)
        otp_b = get_test_outbox()[-1]["otp"]

        # Attempt to use User A's OTP for User B
        res_cross = self.client.post("/verify-otp", data={
            "email": "beta@test.edu",
            "otp": otp_a
        }, follow_redirects=True)

        self.assertEqual(res_cross.status_code, 400)
        self.assertIn(b"Invalid verification code", res_cross.data)

    # 14. Test SMTP Successful Submission (Gmail STARTTLS port 587)
    def test_smtp_successful_submission(self):
        clear_test_outbox()
        fake_server = MagicMock()
        fake_server.send_message.return_value = {}
        smtp_cm = MagicMock()
        smtp_cm.__enter__.return_value = fake_server
        smtp_cm.__exit__.return_value = False

        env_vars = {
            "SMTP_HOST": "smtp.gmail.com",
            "SMTP_PORT": "587",
            "SMTP_USER": "sender.skillguide@gmail.com",
            "SMTP_PASSWORD": "abcd efgh ijkl mnop",
            "SMTP_FROM": "SkillGuide Support <no-reply@skillguide.edu>",
            "SMTP_USE_TLS": "true",
            "SMTP_USE_SSL": "false",
            "RESEND_API_KEY": "",
            "TESTING": "",
            "PYTEST_CURRENT_TEST": "",
        }
        with patch.dict(os.environ, env_vars, clear=False):
            with patch("app.services.email_service.smtplib.SMTP", return_value=smtp_cm) as smtp_cls:
                result = send_verification_email_detailed(
                    "student.inbox@gmail.com",
                    "Riya Sharma",
                    "482913",
                    force_test_outbox=False,
                )

        self.assertTrue(result["success"])
        self.assertEqual(result["status"], STATUS_SMTP_ACCEPTED)
        self.assertEqual(result["provider"], "smtp")
        smtp_cls.assert_called_once_with("smtp.gmail.com", 587, timeout=15)
        fake_server.starttls.assert_called_once()
        # Spaces in 16-char Gmail App Password normalized cleanly before login
        fake_server.login.assert_called_once_with("sender.skillguide@gmail.com", "abcdefghijklmnop")
        fake_server.send_message.assert_called_once()

        sent_msg = fake_server.send_message.call_args[0][0]
        self.assertEqual(sent_msg["Subject"], OTP_EMAIL_SUBJECT)
        self.assertEqual(sent_msg["To"], "student.inbox@gmail.com")
        # Placeholder @skillguide.edu normalized to authenticated Gmail user
        self.assertIn("sender.skillguide@gmail.com", sent_msg["From"])
        self.assertNotIn("no-reply@skillguide.edu", sent_msg["From"])

        plain_body = sent_msg.get_body(preferencelist=("plain",)).get_content()
        html_body = sent_msg.get_body(preferencelist=("html",)).get_content()
        self.assertIn("Hello Riya Sharma,", plain_body)
        self.assertIn("482913", plain_body)
        self.assertIn("valid for 5 minutes", plain_body)
        self.assertIn("482913", html_body)
        # Must NOT touch test outbox
        self.assertEqual(len(get_test_outbox()), 0)

    # 15. Test SMTP Authentication Failure
    def test_smtp_authentication_failure(self):
        fake_server = MagicMock()
        fake_server.login.side_effect = smtplib.SMTPAuthenticationError(535, b"5.7.8 Username and Password not accepted")
        smtp_cm = MagicMock()
        smtp_cm.__enter__.return_value = fake_server
        smtp_cm.__exit__.return_value = False

        env_vars = {
            "SMTP_HOST": "smtp.gmail.com",
            "SMTP_PORT": "587",
            "SMTP_USER": "sender@gmail.com",
            "SMTP_PASSWORD": "wrong_app_password_secret",
            "SMTP_FROM": "sender@gmail.com",
            "SMTP_USE_TLS": "true",
            "RESEND_API_KEY": "",
            "TESTING": "",
            "PYTEST_CURRENT_TEST": "",
        }
        with patch.dict(os.environ, env_vars, clear=False):
            with patch("app.services.email_service.smtplib.SMTP", return_value=smtp_cm):
                result = send_verification_email_detailed("student@gmail.com", "Student", "654321", force_test_outbox=False)

        self.assertFalse(result["success"])
        self.assertEqual(result["status"], STATUS_DELIVERY_FAILED)
        self.assertIn("authentication failed", result["message"].lower())
        self.assertNotIn("wrong_app_password_secret", result["message"])
        self.assertNotIn("654321", result["message"])

    # 16. Test SMTP Connection Failure
    def test_smtp_connection_failure(self):
        env_vars = {
            "SMTP_HOST": "smtp.gmail.com",
            "SMTP_PORT": "587",
            "SMTP_USER": "sender@gmail.com",
            "SMTP_PASSWORD": "abcdefghijklmnop",
            "SMTP_FROM": "sender@gmail.com",
            "SMTP_USE_TLS": "true",
            "RESEND_API_KEY": "",
            "TESTING": "",
            "PYTEST_CURRENT_TEST": "",
        }
        with patch.dict(os.environ, env_vars, clear=False):
            with patch("app.services.email_service.smtplib.SMTP", side_effect=socket.timeout("timed out")):
                result = send_verification_email_detailed("student@gmail.com", "Student", "112233", force_test_outbox=False)

        self.assertFalse(result["success"])
        self.assertEqual(result["status"], STATUS_DELIVERY_FAILED)
        self.assertIn("could not connect to smtp server", result["message"].lower())
        self.assertNotIn("abcdefghijklmnop", result["message"])

    # 17. Test Missing SMTP Configuration (Never Fakes Success or Uses Test Outbox)
    def test_missing_smtp_configuration(self):
        clear_test_outbox()
        env_vars = {
            "SMTP_HOST": "",
            "SMTP_USER": "",
            "SMTP_PASSWORD": "",
            "RESEND_API_KEY": "",
            "TESTING": "",
            "PYTEST_CURRENT_TEST": "",
        }
        with patch.dict(os.environ, env_vars, clear=False):
            result = send_verification_email_detailed("student@gmail.com", "Student", "123456", force_test_outbox=False)

        self.assertFalse(result["success"])
        self.assertEqual(result["status"], STATUS_NOT_CONFIGURED)
        self.assertIn("not configured", result["message"].lower())
        self.assertEqual(len(get_test_outbox()), 0)

    # 18. Test Recipient Rejection
    def test_smtp_recipient_rejection(self):
        fake_server = MagicMock()
        fake_server.send_message.side_effect = smtplib.SMTPRecipientsRefused({"bad@invalid.tld": (550, b"5.1.1 User Unknown")})
        smtp_cm = MagicMock()
        smtp_cm.__enter__.return_value = fake_server
        smtp_cm.__exit__.return_value = False

        env_vars = {
            "SMTP_HOST": "smtp.gmail.com",
            "SMTP_PORT": "587",
            "SMTP_USER": "sender@gmail.com",
            "SMTP_PASSWORD": "abcdefghijklmnop",
            "SMTP_FROM": "sender@gmail.com",
            "SMTP_USE_TLS": "true",
            "RESEND_API_KEY": "",
            "TESTING": "",
            "PYTEST_CURRENT_TEST": "",
        }
        with patch.dict(os.environ, env_vars, clear=False):
            with patch("app.services.email_service.smtplib.SMTP", return_value=smtp_cm):
                result = send_verification_email_detailed("bad@invalid.tld", "Student", "998877", force_test_outbox=False)

        self.assertFalse(result["success"])
        self.assertEqual(result["status"], STATUS_DELIVERY_FAILED)
        self.assertIn("rejected", result["message"].lower())
        self.assertNotIn("abcdefghijklmnop", result["message"])
        self.assertNotIn("998877", result["message"])

    # 19. Test No False Success on Signup & Resend Failure (End-to-End Route Check)
    def test_no_false_success_and_resend_delivery_failure(self):
        clear_test_outbox()
        # Use a Flask app instance with TESTING=False (real delivery path) and empty SMTP config
        fd_non_test, db_non_test = tempfile.mkstemp(suffix=".db")
        try:
            non_test_app = create_app({
                "TESTING": False,
                "DATABASE": db_non_test,
                "SECRET_KEY": "non-test-route-secret",
            })
            with non_test_app.app_context():
                init_db(db_non_test)
            client = non_test_app.test_client()

            # Grab CSRF token from signup page
            signup_page = client.get("/signup")
            import re
            m = re.search(r'name="csrf_token" value="([^"]+)"', signup_page.data.decode("utf-8"))
            csrf_tok = m.group(1)

            env_missing = {
                "SMTP_HOST": "",
                "SMTP_USER": "",
                "SMTP_PASSWORD": "",
                "RESEND_API_KEY": "",
                "TESTING": "",
                "PYTEST_CURRENT_TEST": "",
            }
            with patch.dict(os.environ, env_missing, clear=False):
                res_signup = client.post("/signup", data={
                    "csrf_token": csrf_tok,
                    "name": "Real User",
                    "email": "real.user@gmail.com",
                    "password": "password123",
                    "confirm_password": "password123",
                }, follow_redirects=True)

                self.assertEqual(res_signup.status_code, 200)
                # Must NOT display false success
                self.assertNotIn(b"verification code has been sent to", res_signup.data)
                self.assertNotIn(b"submitted to", res_signup.data)
                self.assertIn(b"not configured", res_signup.data.lower())
                # Outbox must remain empty
                self.assertEqual(len(get_test_outbox()), 0)

                # Refresh CSRF token and test /resend-otp when SMTP fails authentication
                m2 = re.search(r'name="csrf_token" value="([^"]+)"', res_signup.data.decode("utf-8"))
                csrf_tok2 = m2.group(1)

                fake_server = MagicMock()
                fake_server.login.side_effect = smtplib.SMTPAuthenticationError(535, b"Bad credentials")
                smtp_cm = MagicMock()
                smtp_cm.__enter__.return_value = fake_server
                smtp_cm.__exit__.return_value = False

                env_bad_smtp = {
                    "SMTP_HOST": "smtp.gmail.com",
                    "SMTP_PORT": "587",
                    "SMTP_USER": "sender@gmail.com",
                    "SMTP_PASSWORD": "SECRET_TEST_APP_PASSWORD",
                    "SMTP_FROM": "sender@gmail.com",
                    "RESEND_API_KEY": "",
                    "TESTING": "",
                    "PYTEST_CURRENT_TEST": "",
                }
                with patch.dict(os.environ, env_bad_smtp, clear=False):
                    with patch("app.services.email_service.smtplib.SMTP", return_value=smtp_cm):
                        res_resend = client.post("/resend-otp", data={
                            "csrf_token": csrf_tok2,
                            "email": "real.user@gmail.com",
                        }, follow_redirects=True)

                self.assertEqual(res_resend.status_code, 502)
                self.assertIn(b"smtp authentication failed", res_resend.data.lower())
                self.assertNotIn(b"submitted to", res_resend.data)
                self.assertNotIn(b"SECRET_TEST_APP_PASSWORD", res_resend.data)

                # Verify failed resend cleared OTP & cooldown so retry isn't unfairly locked
                conn = get_direct_db(db_non_test)
                user = conn.execute(
                    "SELECT email_verified, otp_hash, otp_resend_after FROM users WHERE email = 'real.user@gmail.com'"
                ).fetchone()
                self.assertEqual(user["email_verified"], 0)
                self.assertEqual(user["otp_hash"], "")
                self.assertEqual(user["otp_resend_after"], "")
        finally:
            os.close(fd_non_test)
            if os.path.exists(db_non_test):
                try:
                    os.remove(db_non_test)
                except PermissionError:
                    pass

    # 20. Test Development Test-Outbox Isolation & Dotenv Loader
    def test_dev_outbox_isolation_and_dotenv_loader(self):
        clear_test_outbox()
        res_signup = self.client.post("/signup", data={
            "name": "Dev Outbox User",
            "email": "dev.outbox@gmail.com",
            "password": "password123",
            "confirm_password": "password123",
        }, follow_redirects=True)

        # In TESTING=True, UI explicitly labels test-outbox capture (not live inbox email)
        self.assertEqual(res_signup.status_code, 200)
        self.assertIn(b"test outbox", res_signup.data.lower())
        self.assertNotIn(b"submitted to dev.outbox@gmail.com", res_signup.data.lower())
        self.assertEqual(len(get_test_outbox()), 1)

        # Verify load_dotenv_file parses quotes without overwriting non-empty env vars
        fd_env, env_path = tempfile.mkstemp(suffix=".env")
        try:
            with os.fdopen(fd_env, "w", encoding="utf-8") as f:
                f.write("# comment line\n")
                f.write('TEST_DOTENV_KEY="value_from_file"\n')
                f.write("export TEST_DOTENV_EXPORT='exported_val'\n")
                f.write("TEST_DOTENV_EXISTING=from_file\n")

            with patch.dict(os.environ, {"TEST_DOTENV_EXISTING": "keep_me"}, clear=False):
                os.environ.pop("TEST_DOTENV_KEY", None)
                os.environ.pop("TEST_DOTENV_EXPORT", None)
                load_dotenv_file(env_path)
                self.assertEqual(os.environ.get("TEST_DOTENV_KEY"), "value_from_file")
                self.assertEqual(os.environ.get("TEST_DOTENV_EXPORT"), "exported_val")
                self.assertEqual(os.environ.get("TEST_DOTENV_EXISTING"), "keep_me")
        finally:
            os.environ.pop("TEST_DOTENV_KEY", None)
            os.environ.pop("TEST_DOTENV_EXPORT", None)
            if os.path.exists(env_path):
                os.remove(env_path)


if __name__ == "__main__":
    unittest.main()
