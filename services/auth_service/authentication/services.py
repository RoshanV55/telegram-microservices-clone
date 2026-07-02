import base64
import hashlib
import hmac
import json
import random
import uuid
from datetime import timedelta

from django.conf import settings
from django.core.cache import caches
from django.core.mail import send_mail
from django.utils import timezone

from .models import TwoFactorAuth


# =====================================================================
# 🔐 LAYER 2: LIGHTWEIGHT TOKEN ENGINE (ZERO DEPENDENCIES)
# =====================================================================
class TokenFamilyRotationEngine:
    def __init__(self):
        # 🟢 SYNCHRONIZED: Explicitly target the aligned "sessions" cache key configuration block
        self.cache = caches['sessions']
        # Session lifecycle sets the lifespan of the refresh system (7 Days)
        self.session_ttl = 7 * 24 * 60 * 60 

    def _generate_fingerprint(self, request) -> str:
        """Extracts client network identifiers and creates a secure SHA-256 hash."""
        x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
        if x_forwarded_for:
            ip = x_forwarded_for.split(',')[0].strip()
        else:
            ip = request.META.get('REMOTE_ADDR', 'unknown_ip')

        user_agent = request.META.get('HTTP_USER_AGENT', 'unknown_agent')
        
        raw_sig = f"{ip}|{user_agent}"
        return hashlib.sha256(raw_sig.encode('utf-8')).hexdigest()

    def _base64_url_encode(self, data: dict) -> str:
        """Encodes dictionary data into a clean JWT-style base64 string."""
        serialized = json.dumps(data, separators=(',', ':')).encode('utf-8')
        return base64.urlsafe_b64encode(serialized).decode('utf-8').rstrip('=')

    def _base64_url_decode(self, payload_str: str) -> dict:
        """Decodes a base64 string back into a Python dictionary payload."""
        rem = len(payload_str) % 4
        if rem > 0:
            payload_str += '=' * (4 - rem)
        return json.loads(base64.urlsafe_b64decode(payload_str.encode('utf-8')).decode('utf-8'))

    def _mint_secure_string(self, payload: dict) -> str:
        """Signs a data payload using Django's SECRET_KEY to prevent client tampering."""
        unsigned_token = self._base64_url_encode(payload)
        signature = hmac.new(
            settings.SECRET_KEY.encode('utf-8'),
            unsigned_token.encode('utf-8'),
            hashlib.sha256
        ).digest()
        encoded_signature = base64.urlsafe_b64encode(signature).decode('utf-8').rstrip('=')
        return f"{unsigned_token}.{encoded_signature}"

    def _verify_and_unpack_string(self, token_string: str) -> dict:
        """Verifies the HMAC signature of a token and unpacks it if genuine."""
        try:
            unsigned_token, signature = token_string.split('.')
            expected_sig = hmac.new(
                settings.SECRET_KEY.encode('utf-8'),
                unsigned_token.encode('utf-8'),
                hashlib.sha256
            ).digest()
            encoded_expected_sig = base64.urlsafe_b64encode(expected_sig).decode('utf-8').rstrip('=')
            
            if not hmac.compare_digest(signature, encoded_expected_sig):
                raise Exception("Token signature verification failed.")
                
            return self._base64_url_decode(unsigned_token)
        except Exception:
            raise Exception("Invalid or structurally corrupt token signature.")

    def create_new_session(self, user, request) -> dict:
        """Establishes an isolated token family footprint state inside Redis DB1."""
        user_id_str = str(user.id)
        session_uuid = str(uuid.uuid4())
        fingerprint = self._generate_fingerprint(request)

        # 1. Create access token payload (Now includes session_uuid tracking)
        access_payload = {
            "token_type": "access",
            "user_id": user_id_str,
            "session_uuid": session_uuid,
            "exp": int((timezone.now() + timedelta(minutes=15)).timestamp())
        }

        # 2. Create refresh token payload (long-lived, bound to Redis session tracking)
        refresh_payload = {
            "token_type": "refresh",
            "user_id": user_id_str,
            "session_uuid": session_uuid,
            "exp": int((timezone.now() + timedelta(seconds=self.session_ttl)).timestamp())
        }

        # Map state schema values using the string-ified user ID for safe-keeping inside Redis
        cache_key = f"session:{user_id_str}:{session_uuid}"
        cache_data = {
            "fingerprint": fingerprint,
            "is_active": True,
            "user_agent": request.META.get('HTTP_USER_AGENT', ''),
            "user_id": user_id_str
        }
        
        # Commit fingerprint state directly to Redis db1 without hitting JSON serialization errors
        self.cache.set(cache_key, cache_data, timeout=self.session_ttl)

        return {
            "access": self._mint_secure_string(access_payload),
            "refresh": self._mint_secure_string(refresh_payload)
        }

    def rotate_token_family(self, request, raw_refresh_token) -> dict:
        """Validates incoming refresh strings and runs high-security anti-hijacking rotations."""
        payload = self._verify_and_unpack_string(raw_refresh_token)
        
        if payload.get("token_type") != "refresh":
            raise Exception("Provided token string is not a valid refresh family token.")

        if timezone.now().timestamp() > payload.get("exp", 0):
            raise Exception("Refresh token lifecycle has expired.")

        # Read back the user_id (which is already stored as a string inside the token payload)
        user_id = payload['user_id']
        session_uuid = payload['session_uuid']

        cache_key = f"session:{user_id}:{session_uuid}"
        session_state = self.cache.get(cache_key)

        # 🚨 ANOMALY DETECTION 1: Token was already rotated or revoked manually
        if not session_state or not session_state.get("is_active"):
            self.cache.delete(cache_key)
            raise Exception("Token family compromised or already used. Absolute revocation triggered.")

        # 🚨 ANOMALY DETECTION 2: User-Agent or IP shifted mid-session (Session Hijacking)
        current_fingerprint = self._generate_fingerprint(request)
        if session_state["fingerprint"] != current_fingerprint:
            self.cache.delete(cache_key)
            raise Exception("Fingerprint mismatch detected! Token hijacking blocked.")

        # --- VERIFICATION PASSED: EXECUTE SINGLE-USE FUSE ---
        self.cache.delete(cache_key)

        from django.contrib.auth import get_user_model
        User = get_user_model()
        try:
            user = User.objects.get(id=user_id)
        except User.DoesNotExist:
            raise Exception("Associated session user no longer exists.")

        # Re-initialize family tree loop
        return self.create_new_session(user, request)


# =====================================================================
# ✉️ BACKUP EMAIL 2FA OTP SERVICES
# =====================================================================
def generate_and_send_otp(two_factor_profile):
    """
    Generates a secure 6-digit code, updates the 2FA row with an 
    expiration timestamp, and delivers it to the backup email.
    """
    otp_code = f"{random.randint(100000, 999999)}"
    
    two_factor_profile.current_otp = otp_code
    two_factor_profile.otp_created_at = timezone.now()
    two_factor_profile.save()
    
    subject = "Your Telegram Clone 2FA Backup Code"
    message = f"Hello,\n\nUse this 6-digit code to verify your backup email account: {otp_code}\n\nThis code will expire in 5 minutes."
    recipient_list = [two_factor_profile.backup_email]
    
    send_mail(
        subject=subject,
        message=message,
        from_email=None,
        recipient_list=recipient_list,
        fail_silently=False,
    )
    return otp_code


def verify_user_otp(two_factor_profile, submitted_otp):
    """
    Validates the user's input code against the database record 
    and verifies if it falls within the safe 5-minute timeframe.
    """
    if not two_factor_profile.current_otp or two_factor_profile.current_otp != submitted_otp:
        return False
        
    expiration_time = two_factor_profile.otp_created_at + timedelta(minutes=5)
    if timezone.now() > expiration_time:
        return False
        
    two_factor_profile.current_otp = None
    two_factor_profile.otp_created_at = None
    two_factor_profile.is_email_verified = True
    two_factor_profile.save()
    
    return True


# =====================================================================
# 📱 SIMULATED PHONE SMS OTP SERVICES
# =====================================================================
def generate_and_send_phone_otp(two_factor_profile):
    """
    Generates a secure 6-digit SMS verification token, stamps the creation time,
    and prints it to the active Docker terminal log stream.
    """
    otp_code = f"{random.randint(100000, 999999)}"
    two_factor_profile.phone_otp = otp_code
    two_factor_profile.phone_otp_created_at = timezone.now()
    two_factor_profile.save()

    print("\n" + "="*60)
    print(f" SIMULATED SMS OTP DISPATCH TO: {two_factor_profile.user.phone_number}")
    print(f" PHONE VERIFICATION CODE:       {otp_code}")
    print(f" VALIDATION WINDOW:             5 MINUTES")
    print("="*60 + "\n")
    return True