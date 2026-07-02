from rest_framework.authentication import BaseAuthentication
from rest_framework.exceptions import AuthenticationFailed
from django.contrib.auth import get_user_model
from django.core.cache import caches
from .services import TokenFamilyRotationEngine
import logging
import re

logger = logging.getLogger(__name__)

class RedisTokenAuthentication(BaseAuthentication):
    """
    Custom DRF Authentication backend validating zero-dependency signed access tokens 
    across synchronized multi-container application replicas using the dedicated sessions cache layer.
    """
    def authenticate(self, request):
        auth_header = request.META.get('HTTP_AUTHORIZATION')
        if not auth_header:
            return None  

        try:
            auth_type, token_string = auth_header.split(' ')
            if auth_type.lower() != 'bearer':
                return None
        except ValueError:
            raise AuthenticationFailed("Invalid Authorization header format. Use 'Bearer <token>'.")

        engine = TokenFamilyRotationEngine()
        
        # 1. Cryptographically unpack the signature token payload
        try:
            payload = engine._verify_and_unpack_string(token_string)
        except Exception as e:
            logger.error(f"Token decryption failure on current replica: {str(e)}")
            raise AuthenticationFailed("Token signature mismatch or corruption detected.")

        user_id = payload.get("user_id")
        if not user_id:
            raise AuthenticationFailed("Malformed token structure: missing user identity context.")

        # 2. 🎯 CLUSTER RESILIENT LOOKUP ROUTER
        session_uuid = payload.get("session_uuid") or payload.get("session_id") or payload.get("sid")
        session_cache = caches['sessions']
        session_state = None

        # If a valid session identifier exists in the token, perform a direct lookup
        if session_uuid and str(session_uuid) != "None":
            cache_key = f"session:{user_id}:{session_uuid}"
            session_state = session_cache.get(cache_key)
        
        # 🔄 FALLBACK SCAN: If token claim is missing/None, scan Redis for this user's active session
        if not session_state:
            logger.info(f"Session key trace missing or None in payload token. Initiating cluster lookup for user: {user_id}")
            try:
                # Access the native raw redis client backend driving django-redis
                client = session_cache.client.get_client()
                
                # Scan for any session keys bound to this specific user ID
                match_pattern = f"*session:{user_id}:*"
                matching_keys = client.keys(match_pattern)
                
                for byte_key in matching_keys:
                    str_key = byte_key.decode('utf-8') if isinstance(byte_key, bytes) else byte_key
                    
                    # Clean the django-redis version prefix if it exists (e.g., ":1:session:user_id:uuid")
                    if str_key.startswith(":"):
                        parts = str_key.split(":")
                        # Reconstruct standard key syntax pulling from the true core segments
                        # parts mapping: ['', '1', 'session', '<user_id>', '<session_uuid>']
                        if len(parts) >= 5:
                            clean_key = f"session:{parts[3]}:{parts[4]}"
                        else:
                            continue
                    else:
                        clean_key = str_key

                    state = session_cache.get(clean_key)
                    if state and state.get("is_active"):
                        session_state = state
                        logger.info(f"✅ CLUSTER MATCH FOUND: Connected session via database scan: {clean_key}")
                        break
            except Exception as scan_err:
                logger.error(f"Distributed cluster scanning issue: {str(scan_err)}")

        # 3. Guard Evaluation Check
        if not session_state:
            logger.warning(f"Session reference completely missing from Redis cluster state for user: {user_id}")
            raise AuthenticationFailed("Session reference not found or expired on this application node.")

        if not session_state.get("is_active"):
            raise AuthenticationFailed("Session has been explicitly revoked or expired.")

        # 4. Anti-Hijacking Check (Stabilized for Reverse Proxy Hop Variances)
        stored_fingerprint = session_state.get("fingerprint")
        current_fingerprint = engine._generate_fingerprint(request)

        if stored_fingerprint != current_fingerprint:
            # Cross-verify using the unmutated browser agent headers
            stored_user_agent = session_state.get("user_agent") or payload.get("user_agent")
            current_user_agent = request.META.get('HTTP_USER_AGENT', '')

            # 🚀 FIX: Normalize strings by lowering case and stripping out all layout whitespace variation
            norm_stored = re.sub(r'\s+', '', str(stored_user_agent)).lower() if stored_user_agent else ""
            norm_current = re.sub(r'\s+', '', str(current_user_agent)).lower() if current_user_agent else ""

            if norm_stored and norm_stored != norm_current:
                logger.error(f"Security environment breach alert: User Agent mutated across pipeline execution.\nStored: {stored_user_agent}\nCurrent: {current_user_agent}")
                raise AuthenticationFailed("Security environment shift detected. Access Denied.")

        # 5. ⚡ HIGH-PERFORMANCE MULTI-TIER PROFILE HYDRATION STRATEGY
        User = get_user_model()
        profile_cache_key = f"user:profile:{user_id}"
        
        # Pull profile values directly out of the shared session cache cluster
        cached_profile = session_cache.get(profile_cache_key)
        
        if cached_profile:
            # Instantiate a clean User object model directly out of cache memory structures
            user = User(
                id=cached_profile.get('id'),
                phone_number=cached_profile.get('phone_number'),
                username=cached_profile.get('username'),
                first_name=cached_profile.get('first_name'),
                bio=cached_profile.get('bio'),
                profile_pic=cached_profile.get('profile_pic')
            )
            # Instruct Django core engine that this instance already exists in database layers
            user._state.adding = False
            logger.info(f"🚀 CACHE HIT: Hydrated profile attributes seamlessly out of Redis for user: {user_id}")
        else:
            # Cache Miss -> Drop back safely to PostgreSQL storage
            logger.info(f"💾 CACHE MISS: Fetching core profile states from PostgreSQL database for user: {user_id}")
            try:
                user = User.objects.get(id=user_id)
            except User.DoesNotExist:
                raise AuthenticationFailed("User associated with this token no longer exists.")
            
            # Extract standard properties into serializable dictionary elements
            profile_data = {
                "id": str(user.id),
                "phone_number": getattr(user, 'phone_number', None),
                "username": user.username,
                "first_name": user.first_name,
                "bio": getattr(user, 'bio', None),
                "profile_pic": user.profile_pic.name if hasattr(user, 'profile_pic') and user.profile_pic else None
            }
            
            # Commit payload back up into Redis cluster (Cache lifecycle window: 1 hour)
            try:
                session_cache.set(profile_cache_key, profile_data, timeout=3600)
            except Exception as cache_write_err:
                logger.error(f"Non-blocking error saving profile payload into Redis cache: {str(cache_write_err)}")

        # 🟢 FIXED: Return the original string token to fulfill DRF expected interface contracts downstream
        return (user, token_string)

    def authenticate_header(self, request):
        return 'Bearer'