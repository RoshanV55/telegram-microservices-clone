import os
import hmac
import hashlib
import base64
import json
import logging
from django.conf import settings

logger = logging.getLogger(__name__)

class TokenFamilyRotationEngine:
    """
    Cryptographic extraction engine shared across microservices to safely unpack
    secure signature tokens and compute client fingerprints without hitting a relational DB.
    """
    def __init__(self):
        # Fall back to settings.SECRET_KEY if DJANGO_CHAT_SECRET_KEY isn't available
        self.secret_key = getattr(settings, 'SECRET_KEY', 'chat-fallback-secret-key-998877').encode('utf-8')

    def _generate_fingerprint(self, request):
        """
        Generates a highly stable hardware environment fingerprint based on unmutated 
        browser metrics to prevent hijacking/replay token attacks over Kong proxy hops.
        """
        user_agent = request.META.get('HTTP_USER_AGENT', '')
        accept_lang = request.META.get('HTTP_ACCEPT_LANGUAGE', '')
        
        # We extract standard forward-headers in case Kong is acting as a reverse proxy
        ip_source = request.META.get('HTTP_X_FORWARDED_FOR', request.META.get('REMOTE_ADDR', '127.0.0.1'))
        # Take primary IP component if split over multiple proxy routes
        ip_source = ip_source.split(',')[0].strip()

        raw_fingerprint_payload = f"{user_agent}|{accept_lang}|{ip_source}"
        return hashlib.sha256(raw_fingerprint_payload.encode('utf-8')).hexdigest()

    def _verify_and_unpack_string(self, token_string):
        """
        Verifies the digital signature appended to the token and safely 
        unpacks the underlying JSON dictionary payload data structures.
        """
        if not token_string:
            raise ValueError("Empty signature token string supplied context.")

        try:
            # 1. Separate the raw token message text from the appended HMAC signature checksum
            if '.' not in token_string:
                raise ValueError("Malformed token format structure missing signature delimiter.")
                
            encoded_payload, provided_signature = token_string.split('.', 1)

            # 2. Re-compute the expected HMAC-SHA256 signature locally using our shared secret key
            expected_signature_bytes = hmac.new(
                self.secret_key,
                msg=encoded_payload.encode('utf-8'),
                digestmod=hashlib.sha256
            ).digest()
            
            # Base64 URL-safe match format compilation strings
            expected_signature = base64.urlsafe_b64encode(expected_signature_bytes).decode('utf-8').rstrip('=')

            # 3. Perform a constant-time cryptographic string compare to fully prevent timing attacks
            if not hmac.compare_digest(expected_signature, provided_signature):
                raise ValueError("Cryptographic verification failure: signature tampering or mismatch.")

            # 4. Safely unpack URL-safe Base64 values back into standard JSON dictionaries
            padding_needed = 4 - (len(encoded_payload) % 4)
            padded_encoded_payload = encoded_payload + ("=" * padding_needed)
            
            decoded_bytes = base64.urlsafe_b64decode(padded_encoded_payload.encode('utf-8'))
            payload_data = json.loads(decoded_bytes.decode('utf-8'))

            return payload_data

        except Exception as err:
            logger.error(f"Cryptographic unpacking routine blocked: {str(err)}")
            raise ValueError(f"Token validation sequence failed: {str(err)}")