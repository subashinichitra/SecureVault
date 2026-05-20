import smtplib
import traceback
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from datetime import datetime

# ── Email Configuration ────────────────────────────────────────
SENDER_EMAIL    = "subashinichitra2005@gmail.com"
SENDER_PASSWORD = "decl zjhg ndgg fpqj"       # Gmail App Password
RECEIVER_EMAIL  = "subashinir2025@gmail.com"   # Default recipient


def send_alert(subject: str, message: str, receiver: str = None) -> bool:
    """
    Send a plain-text + HTML email alert via Gmail SMTP SSL.

    Parameters
    ----------
    subject  : email subject line
    message  : plain text body
    receiver : override recipient (default: RECEIVER_EMAIL)

    Returns True on success, False on failure.
    """
    to_addr = receiver or RECEIVER_EMAIL

    try:
        # Build multipart message so it renders nicely in Gmail
        msg = MIMEMultipart("alternative")
        msg["From"]    = f"SecureVault <{SENDER_EMAIL}>"
        msg["To"]      = to_addr
        msg["Subject"] = f"[SecureVault] {subject}"

        # Plain text part
        plain = message
        msg.attach(MIMEText(plain, "plain"))

        # HTML part  
        html_body = message.replace("\n", "<br>")
        html = f"""
        <html><body style="font-family:Arial,sans-serif;background:#0d0d12;
               color:#e2e8f0;padding:32px">
          <div style="max-width:580px;margin:auto;background:#1a1a2e;
               border-radius:12px;padding:28px;border:1px solid #2d2d44">
            <div style="font-size:22px;font-weight:700;color:#8b5cf6;
                 margin-bottom:8px">🛡 SecureVault Alert</div>
            <div style="font-size:18px;font-weight:600;margin-bottom:16px;
                 color:#fff">{subject}</div>
            <div style="background:#0d0d12;border-radius:8px;padding:16px;
                 font-family:monospace;font-size:13px;line-height:1.7;
                 color:#c4b5fd">{html_body}</div>
            <div style="margin-top:20px;font-size:11px;color:#64748b">
              Sent by SecureVault · {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
              · Recipient: {to_addr}
            </div>
          </div>
        </body></html>"""
        msg.attach(MIMEText(html, "html"))

        # Connect via SSL on port 465
        with smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=15) as server:
            server.ehlo()
            server.login(SENDER_EMAIL, SENDER_PASSWORD)
            server.sendmail(SENDER_EMAIL, to_addr, msg.as_string())

        print(f"[Email] ✅ Alert sent to {to_addr} — Subject: {subject}")
        return True

    except smtplib.SMTPAuthenticationError:
        print("[Email] ❌ Authentication failed.")
        print("        Make sure 2-Step Verification is ON for subashinichitra2005@gmail.com")
        print("        and the App Password 'decl zjhg ndgg fpqj' is still valid.")
        print("        Generate a new one at: https://myaccount.google.com/apppasswords")
        return False

    except smtplib.SMTPException as e:
        print(f"[Email] ❌ SMTP error: {e}")
        return False

    except Exception as e:
        print(f"[Email] ❌ Unexpected error: {e}")
        traceback.print_exc()
        return False


def test_email_connection() -> dict:
    """
    Test SMTP connection and send a test email to RECEIVER_EMAIL.
    Called from /api/test-email endpoint.
    Returns dict with success, message.
    """
    ok = send_alert(
        subject="Test Email — Connection Verified",
        message=(
            f"Hello!\n\n"
            f"This is a test email from SecureVault.\n"
            f"Your email alerts are configured correctly.\n\n"
            f"Sender   : {SENDER_EMAIL}\n"
            f"Receiver : {RECEIVER_EMAIL}\n"
            f"Time     : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n"
            f"You will receive alerts at this address when:\n"
            f"  • Ransomware is detected (risk score > 4)\n"
            f"  • Files are auto-isolated to quarantine\n"
            f"  • Emergency backup is triggered"
        )
    )
    if ok:
        return {"success": True,  "message": f"Test email sent to {RECEIVER_EMAIL}"}
    else:
        return {"success": False, "message": "Failed — check App Password. See console for details."}
