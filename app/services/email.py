import aiosmtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

from app.config import settings


async def send_email(to_email: str, subject: str, html_content: str) -> bool:
    if not settings.smtp_user:
        print(f"Email would be sent to {to_email}: {subject}")
        return True

    message = MIMEMultipart("alternative")
    message["From"] = settings.from_email
    message["To"] = to_email
    message["Subject"] = subject
    message.attach(MIMEText(html_content, "html"))

    try:
        await aiosmtplib.send(
            message,
            hostname=settings.smtp_host,
            port=settings.smtp_port,
            username=settings.smtp_user,
            password=settings.smtp_password,
            start_tls=True,
        )
        return True
    except Exception as e:
        print(f"Failed to send email: {e}")
        return False


async def send_verification_email(to_email: str, token: str) -> bool:
    verify_url = f"{settings.frontend_url}/verify-email?token={token}"
    html = f"""
    <h1>Verify Your Email</h1>
    <p>Click the link below to verify your email address:</p>
    <a href="{verify_url}">Verify Email</a>
    <p>This link expires in 24 hours.</p>
    """
    return await send_email(to_email, "Verify Your Email", html)


async def send_password_reset_email(to_email: str, token: str) -> bool:
    reset_url = f"{settings.frontend_url}/reset-password?token={token}"
    html = f"""
    <h1>Reset Your Password</h1>
    <p>Click the link below to reset your password:</p>
    <a href="{reset_url}">Reset Password</a>
    <p>This link expires in 1 hour. If you didn't request this, ignore this email.</p>
    """
    return await send_email(to_email, "Reset Your Password", html)
