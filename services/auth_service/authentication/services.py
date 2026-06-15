import random
from django.core.mail import send_mail
from django.utils import timezone
from datetime import timedelta
from .models import TwoFactorAuth

def generate_and_send_otp(two_factor_profile):
    """
    Generates a secure 6-digit code, updates the 2FA row with an 
    expiration timestamp, and delivers it to the backup email.
    """
    # 1. Generate a random 6-digit numeric string
    otp_code = f"{random.randint(100000, 999999)}"
    
    # 2. Save the code and set a strict 5-minute lifespan
    two_factor_profile.current_otp = otp_code
    two_factor_profile.otp_created_at = timezone.now()
    two_factor_profile.save()
    
    # 3. Build out the email payload
    subject = "Your Telegram Clone 2FA Backup Code"
    message = f"Hello,\n\nUse this 6-digit code to verify your backup email account: {otp_code}\n\nThis code will expire in 5 minutes."
    recipient_list = [two_factor_profile.backup_email]
    
    # 4. Fire the email out using Django's core engine
    send_mail(
        subject=subject,
        message=message,
        from_email=None,  # Automatically falls back to settings.DEFAULT_FROM_EMAIL
        recipient_list=recipient_list,
        fail_silently=False,
    )
    return otp_code


def verify_user_otp(two_factor_profile, submitted_otp):
    """
    Validates the user's input code against the database record 
    and verifies if it falls within the safe 5-minute timeframe.
    """
    # Guardrail 1: Check if an OTP even exists in the DB row or matches
    if not two_factor_profile.current_otp or two_factor_profile.current_otp != submitted_otp:
        return False
        
    # Guardrail 2: Enforce the 5-minute expiration clock
    expiration_time = two_factor_profile.otp_created_at + timedelta(minutes=5)
    if timezone.now() > expiration_time:
        return False  # OTP has expired
        
    # If both checks pass, consume the OTP so it can't be reused maliciously
    two_factor_profile.current_otp = None
    two_factor_profile.otp_created_at = None
    two_factor_profile.is_email_verified = True
    two_factor_profile.save()
    
    return True