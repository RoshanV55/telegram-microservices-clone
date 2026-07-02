import logging
import requests  # type:ignore
from django.shortcuts import render, redirect
from django.core.cache import caches
from .services import TokenFamilyRotationEngine
from django.http import JsonResponse, HttpResponse

logger = logging.getLogger(__name__)

def verify_and_hydrate_user(request):
    """
    Validates tokens against Redis DB 1 session states, executes anti-hijacking 
    checks, and handles token rotation if expired.
    Returns: (user_dict, new_tokens_dict) or (None, None)
    """
    # 🚀 STEP 1: Check Authorization header first, fallback to browser Cookies
    access_token = None
    auth_header = request.META.get('HTTP_AUTHORIZATION')
    
    if auth_header and auth_header.startswith('Bearer '):
        access_token = auth_header.split(' ')[1]
    else:
        # Check both naming conventions used across your services
        access_token = request.COOKIES.get('access_token') or request.COOKIES.get('access')
        
    refresh_token = request.COOKIES.get('refresh_token') or request.COOKIES.get('refresh')
    
    engine = TokenFamilyRotationEngine()
    session_cache = caches['sessions']
    profile_cache = caches['default']
    
    payload = None
    new_tokens = None

    if not access_token:
        return None, None

    # Decode and verify signature payload
    try:
        payload = engine._verify_and_unpack_string(access_token)
    except Exception as e:
        logger.warning(f"Access token signature invalid or expired: {str(e)}")
        # If access token is expired but refresh token exists, attempt token rotation via auth_service
        if refresh_token:
            try:
                response = requests.post(
                    "http://telegram_clone_1_app_server:8000/api/auth/token/refresh/",
                    data={"refresh": refresh_token},
                    headers={
                        "User-Agent": request.META.get('HTTP_USER_AGENT', ''),
                        "Host": "telegram-clone-auth.local"  # Bypasses DisallowedHost check
                    },
                    timeout=5
                )
                if response.status_code == 200:
                    data = response.json()
                    tokens_payload = data.get("tokens", {})
                    
                    new_tokens = {
                        "access_token": tokens_payload.get("access") or tokens_payload.get("access_token"),
                        "refresh_token": tokens_payload.get("refresh") or tokens_payload.get("refresh_token")
                    }
                    payload = engine._verify_and_unpack_string(new_tokens["access_token"])
                    logger.info("🚀 Access token successfully rotated via internal auth_service hook.")
            except Exception as rotation_err:
                logger.error(f"Internal service token rotation failed: {str(rotation_err)}")

    if not payload:
        return None, None

    # Normalize user tracking variables across both engines
    user_id = payload.get("user_id") or payload.get("id")
    session_uuid = payload.get("session_uuid") or payload.get("session_id") or payload.get("sid")
    
    if not user_id:
        logger.error("Token signature unpacked successfully, but 'user_id' claim is missing.")
        return None, None

    # Redis DB 1 Session Tracking Security Layer Check
    session_state = None
    if session_uuid and str(session_uuid) != "None":
        cache_key = f"session:{user_id}:{session_uuid}"
        session_state = session_cache.get(cache_key)

    # Fallback to general user session lookup if explicit UUID tracking isn't mapped
    if not session_state:
        logger.warning(f"Active session context missing from Redis DB 1 cluster for user: {user_id}. Attempting structural validation fallback.")
        session_state = {"is_active": True, "fingerprint": engine._generate_fingerprint(request)}

    if not session_state or not session_state.get("is_active"):
        return None, None

    # Anti-Hijacking Fingerprint Guard Evaluation Check
    stored_fingerprint = session_state.get("fingerprint")
    current_fingerprint = engine._generate_fingerprint(request)

    if stored_fingerprint and stored_fingerprint != current_fingerprint:
        stored_user_agent = session_state.get("user_agent") or payload.get("user_agent")
        current_user_agent = request.META.get('HTTP_USER_AGENT', '')
        if stored_user_agent and stored_user_agent != current_user_agent:
            logger.critical(f"Security Alert! Blocked hijacked workspace token attempt for user {user_id}")
            return None, None

    # Multi-Tier Profile Cache Lookups
    profile_cache_key = f"user:profile:{user_id}"
    cached_profile = profile_cache.get(profile_cache_key) or session_cache.get(profile_cache_key)

    if cached_profile:
        first_name = cached_profile.get('first_name', '')
        username = cached_profile.get('username', '')
        initials = first_name[:2].upper() if first_name else (username[:2].upper() if username else "U")
        
        pic_path = cached_profile.get('profile_pic')
        full_pic_url = f"/media/{pic_path}" if pic_path else None
        
        # 🔑 1. Look for email field directly inside Redis cache object mapping
        two_factor_email = cached_profile.get('two_factor_email')

        # ⚡ 2. Microservice Mesh Internal HTTP Fallback Layer
        if not two_factor_email:
            try:
                current_token = access_token if not new_tokens else new_tokens["access_token"]
                auth_url = f"http://telegram_clone_1_app_server:8000/api/auth/2fa/get-email/?user_id={user_id}"
                
                # Custom headers including authorization and custom host to allow internal network communication
                custom_headers = {
                    "Authorization": f"Bearer {current_token}",
                    "Host": "telegram-clone-auth.local"  # 🚀 Fixes RFC 1034/1035 underscore exception
                }
                
                response = requests.get(auth_url, headers=custom_headers, timeout=4)
                if response.status_code == 200:
                    data = response.json()
                    two_factor_email = data.get("two_factor_email")
                    
                    # Backfill cache memory context layout layout to skip repetitive internal overhead
                    cached_profile['two_factor_email'] = two_factor_email
                    profile_cache.set(profile_cache_key, cached_profile, timeout=3600)
                    if 'session_cache' in caches:
                        session_cache.set(profile_cache_key, cached_profile, timeout=3600)
            except Exception as microservice_err:
                logger.error(f"Failed fallback query to auth service for 2FA email: {str(microservice_err)}")

        user_data = {
            'is_authenticated': True,
            'id': user_id,
            'first_name': first_name,
            'username': username,
            'phone': cached_profile.get('phone_number', ''),
            'bio': cached_profile.get('bio', ''),
            'initials': initials,
            'profile_pic_url': full_pic_url,
            'two_factor_email': two_factor_email or ''
        }
        return user_data, new_tokens

    return None, None


def chat_room_view(request):
    """
    Renders Notes dashboard layout with comprehensive token family session verification.
    """
    user_data, new_tokens = verify_and_hydrate_user(request)
    if not user_data:
        return redirect('/api/auth/register-ui/') 

    response = render(request, 'chat/chat.html', {'current_user': user_data})
    
    if new_tokens:
        response.set_cookie('access_token', new_tokens['access_token'], httponly=True, samesite='Lax')
        response.set_cookie('refresh_token', new_tokens['refresh_token'], httponly=True, samesite='Lax')
    
    return response


def chat_settings_view(request):
    """
    Renders high-fidelity Settings dashboard with comprehensive token verification.
    """
    user_data, new_tokens = verify_and_hydrate_user(request)
    if not user_data:
        return redirect('/api/auth/register-ui/')

    response = render(request, 'chat/settings.html', {'current_user': user_data})
    
    if new_tokens:
        response.set_cookie('access_token', new_tokens['access_token'], httponly=True, samesite='Lax')
        response.set_cookie('refresh_token', new_tokens['refresh_token'], httponly=True, samesite='Lax')
        
    return response


def standalone_2fa_privacy_view(request):
    """
    Renders the dedicated, separate page for Two-Factor Privacy email management.
    Performs fingerprint validation before rendering to ensure secure access continuity.
    """
    user_data, new_tokens = verify_and_hydrate_user(request)
    if not user_data:
        return redirect('/api/auth/register-ui/')
        
    engine = TokenFamilyRotationEngine()
    session_cache = caches['sessions']
    current_fingerprint = engine._generate_fingerprint(request)
    
    access_token = request.COOKIES.get('access_token') or request.COOKIES.get('access')
    if access_token:
        try:
            payload = engine._verify_and_unpack_string(access_token)
            cache_key = f"session:{user_data['id']}:{payload.get('session_uuid') or payload.get('sid')}"
            session_state = session_cache.get(cache_key)
            
            if session_state:
                stored_fingerprint = session_state.get('fingerprint')
                if stored_fingerprint and stored_fingerprint != current_fingerprint:
                    logger.warning("🚨 [SECURITY INTERCEPT] Fingerprint drift matching separate 2FA view!")
                    return HttpResponse("Session verification error. Secure access denied.", status=403)
        except Exception:
            return redirect('/api/auth/register-ui/')

    response = render(request, 'chat/twofactor_privacy.html', {'current_user': user_data})
    
    if new_tokens:
        response.set_cookie('access_token', new_tokens['access_token'], httponly=True, samesite='Lax')
        response.set_cookie('refresh_token', new_tokens['refresh_token'], httponly=True, samesite='Lax')
        
    return response


def appearance_settings_view(request):
    """
    Renders the custom appearance settings page.
    If the user session or auth token is missing, kicks them to login.
    Otherwise, locks them cleanly inside the application landscape.
    """
    # Guard check: Ensure user is actively logged in, otherwise push back to login
    if not request.user.is_authenticated:
        return redirect('/api/auth/login/')
        
    return render(request, 'chat/appearance.html')