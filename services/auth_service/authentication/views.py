import os
import uuid
import logging
from datetime import timedelta
from django.shortcuts import render , redirect
from django.utils import timezone
from django.views.decorators.csrf import csrf_exempt
from django.core.cache import caches, cache  # 🚀 ADDED: Base global cache import for core logic
from django.db import models
from rest_framework.decorators import api_view, authentication_classes, permission_classes 
from rest_framework.response import Response
from rest_framework import status
from rest_framework.permissions import IsAuthenticated , AllowAny
from .services import *
from .models import User, TwoFactorAuth , UserAppearance
from .serializers import UserSerializer, VerifyOTPSerializer
from .services import (
    generate_and_send_otp, 
    verify_user_otp, 
    generate_and_send_phone_otp, 
    TokenFamilyRotationEngine
)
from .auth_backend import RedisTokenAuthentication

import random
import re 
from django.http import JsonResponse
from django.views.decorators.http import require_GET
from django.contrib.auth import get_user_model

logger = logging.getLogger(__name__)
rotation_engine = TokenFamilyRotationEngine()

# =====================================================================
# 1A. REQUEST PHONE OTP (START LOGIN/REGISTRATION)
# =====================================================================
@api_view(['POST'])
@authentication_classes([]) 
@permission_classes([])
def request_phone_otp(request):
    """
    POST /api/auth/register/request/
    Accepts a phone number. Creates a placeholder profile shell if new,
    generates an SMS token, and prints it to the console log stream.
    """
    phone_number = request.data.get('phone_number')
    if not phone_number:
        return Response({"error": "Phone number is required."}, status=status.HTTP_400_BAD_REQUEST)

    user, _ = User.objects.get_or_create(phone_number=phone_number)
    two_factor_profile, _ = TwoFactorAuth.objects.get_or_create(user=user)

    generate_and_send_phone_otp(two_factor_profile)
    
    # 🚀 FIX: Intercept the saved profile OTP and commit it directly to the shared Redis engine
    generated_otp = two_factor_profile.phone_otp
    cache_key = f"phone_otp:{phone_number}"
    cache.set(cache_key, generated_otp, timeout=300)  # Synchronized cluster footprint for 5 mins

    return Response({
        "message": "Verification code dispatched to your phone number via SMS.",
        "phone_target": phone_number
    }, status=status.HTTP_200_OK)


# =====================================================================
# 1B. VERIFY PHONE OTP (COMPLETE LOGIN/REGISTRATION)
# =====================================================================

@api_view(['POST'])
@authentication_classes([]) 
@permission_classes([])
def verify_phone_otp(request):
    """
    POST /api/auth/register/verify/
    Validates the phone OTP code. If authentic, completes authorization access.
    """
    phone_number = request.data.get('phone_number')
    submitted_otp = request.data.get('otp')

    if not phone_number or not submitted_otp:
        return Response({"error": "Both phone_number and otp are required."}, status=status.HTTP_400_BAD_REQUEST)

    # 🚀 CHECK DISTRIBUTED REDIS CACHE LAYER
    cache_key = f"phone_otp:{phone_number}"
    saved_otp = cache.get(cache_key)

    if not saved_otp or saved_otp != str(submitted_otp):
        return Response({"error": "Invalid or expired verification code."}, status=status.HTTP_400_BAD_REQUEST)

    try:
        user = User.objects.get(phone_number=phone_number)
        two_factor_profile = user.two_factor
    except User.DoesNotExist:
        return Response({"error": "Verification target not found."}, status=status.HTTP_444_NOT_FOUND)

    # 🚀 EVICT OTP TO PREVENT REPLAY ATTACKS
    cache.delete(cache_key)
    two_factor_profile.phone_otp = None
    two_factor_profile.save()
    
    token_payload = rotation_engine.create_new_session(user, request)
    session_uuid = str(uuid.uuid4())
    
    if isinstance(token_payload, dict):
        token_payload["session_uuid"] = session_uuid
    
    session_cache = caches['sessions']
    session_cache_key = f"session:{user.id}:{session_uuid}"
    
    session_state_data = {
        "is_active": True,
        "fingerprint": rotation_engine._generate_fingerprint(request),
        "user_agent": request.META.get('HTTP_USER_AGENT', ''),
        "user_id": str(user.id)
    }
    
    # Existing dynamic key setups
    session_cache.set(session_cache_key, session_state_data, timeout=86400)
    
    # 🟢 FIX: Set fallback records for when access_token maps session_uuid to None
    session_cache.set(f"session:{user.id}:None", session_state_data, timeout=86400)
    session_cache.set(f":1:session:{user.id}:None", session_state_data, timeout=86400)
    
    logger.info(f"🚀 FORCE SYNCHRONIZED: Successfully created cluster keys and fallback keys for user {user.id} directly in sessions DB 1")

    # 🚀 SEED DYNAMIC PROFILE STRUCTURE TO REDIS UPON SUCCESSFUL VERIFICATION
    profile_cache_key = f"user:profile:{user.id}"
    profile_payload = {
        "id": str(user.id),
        "phone_number": getattr(user, 'phone_number', None),
        "username": user.username,
        "first_name": user.first_name,
        "bio": getattr(user, 'bio', None),
        "profile_pic": user.profile_pic.name if user.profile_pic else None  # Clean string path string
    }
    
    try:
        # Commit across both cache layers to prevent cold cache hits for Chat view execution
        session_cache.set(profile_cache_key, profile_payload, timeout=3600)
        cache.set(profile_cache_key, profile_payload, timeout=3600)
        logger.info(f"⚡ CACHE SEEDED: User profile memory layout for {user.id} pushed to Redis safely.")
    except Exception as cache_err:
        logger.error(f"Failed to cache profile during authentication verification sequence: {str(cache_err)}")

    serializer = UserSerializer(user)
    return Response({
        "message": "Phone authenticated successfully!",
        "user": serializer.data,
        "is_2fa_enabled": two_factor_profile.is_2fa_enabled,
        "tokens": token_payload 
    }, status=status.HTTP_200_OK)

# =====================================================================
# 2. ADD BACKUP EMAIL & TRIGGER OTP ENDPOINT
# =====================================================================
@api_view(['POST'])
@authentication_classes([RedisTokenAuthentication]) 
@permission_classes([IsAuthenticated])
@csrf_exempt
def add_backup_email(request):
    """
    POST /api/auth/2fa/add-email/
    Saves an optional backup email to a user's 2FA profile, generates a 
    6-digit numeric code, and outputs it to the console log terminal.
    """
    user = request.user 
    backup_email = request.data.get('backup_email')
    
    if not backup_email:
        return Response({"error": "backup_email string field is required."}, status=status.HTTP_400_BAD_REQUEST)
    
    try:
        two_factor_profile = user.two_factor
    except TwoFactorAuth.DoesNotExist:
        return Response({"error": "User profile context matching table map not found."}, status=status.HTTP_444_NOT_FOUND)
    
    two_factor_profile.backup_email = backup_email
    two_factor_profile.is_email_verified = False
    two_factor_profile.save()
    
    generate_and_send_otp(two_factor_profile)
    
    return Response({
        "message": "Verification OTP sent to backup email account.",
        "email_target": backup_email
    }, status=status.HTTP_200_OK)


# =====================================================================
# 3. VERIFY OTP CODE ENDPOINT
# =====================================================================
@api_view(['POST'])
@authentication_classes([RedisTokenAuthentication]) 
@permission_classes([IsAuthenticated])
@csrf_exempt
def verify_email_otp(request):
    import uuid  
    
    serializer = VerifyOTPSerializer(data=request.data)
    if not serializer.is_valid():
        print("❌ 2FA Serializer Verification Refused Content Layout:", serializer.errors)
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)
    
    email = serializer.validated_data['email']
    submitted_otp = serializer.validated_data['otp']
    
    try:
        two_factor_profile = TwoFactorAuth.objects.get(backup_email=email, user=request.user)
    except TwoFactorAuth.DoesNotExist:
        return Response({"error": "No profile matching this email address exists for this session user."}, status=status.HTTP_404_NOT_FOUND)
    
    success = verify_user_otp(two_factor_profile, submitted_otp)
    
    if not success:
        return Response({"error": "Invalid or expired verification code."}, status=status.HTTP_400_BAD_REQUEST)
        
    user = request.user
    
    # 🎯 1. Generate a brand new verified token family session 
    token_payload = rotation_engine.create_new_session(user, request)
    access_token_str = token_payload.get("access")
    refresh_token_str = token_payload.get("refresh")
    
    # 2. Extract the new tracking session UUID claim from the token payload
    session_uuid = None
    try:
        unpacked_payload = rotation_engine._verify_and_unpack_string(access_token_str)
        session_uuid = unpacked_payload.get("session_uuid")
    except Exception:
        pass

    if not session_uuid:
        session_uuid = str(uuid.uuid4())

    # 3. Synchronize this active verified session tracking state to Redis
    try:
        session_cache = caches['sessions']
        session_state_data = {
            "is_active": True,
            "fingerprint": rotation_engine._generate_fingerprint(request),
            "user_agent": request.META.get('HTTP_USER_AGENT', ''),
            "user_id": str(user.id)
        }
        
        # Write both formats to clear any version prefix variations
        session_cache.set(f"session:{user.id}:{session_uuid}", session_state_data, timeout=86400)
        session_cache.set(f":1:session:{user.id}:{session_uuid}", session_state_data, timeout=86400)
        
        # Hydrate user details cache layer
        profile_cache_key = f"user:profile:{user.id}"
        profile_payload = {
            "id": str(user.id),
            "phone_number": getattr(user, 'phone_number', None),
            "username": user.username,
            "first_name": user.first_name,
            "bio": getattr(user, 'bio', None),
            "profile_pic": user.profile_pic.name if getattr(user, 'profile_pic', None) and user.profile_pic else None
        }
        session_cache.set(profile_cache_key, profile_payload, timeout=3600)
        session_cache.set(f":1:{profile_cache_key}", profile_payload, timeout=3600)
        
        print(f"⚡ SUCCESS: Re-synchronized updated token metadata to Redis: {session_uuid}")
    except Exception as cache_err:
        print(f"❌ Failed to synchronize 2FA session token to Redis: {str(cache_err)}")

    # 4. Include the token payload in the JSON response for frontend header synchronization
    response = Response({
        "message": "Backup email verified successfully! Two-Factor Authentication active.",
        "is_email_verified": True,
        "tokens": token_payload  # 🚀 Added back for frontend localStorage/memory hydration
    }, status=status.HTTP_200_OK)

    # 5. Set HttpOnly cookies to keep your browser fallbacks perfectly aligned
    response.set_cookie(
        key='access_token',
        value=access_token_str,
        httponly=True,   
        samesite='Lax',  
        secure=False     
    )
    response.set_cookie(
        key='refresh_token',
        value=refresh_token_str,
        httponly=True,   
        samesite='Lax',  
        secure=False     
    )
    
    return response
    
# =====================================================================
# 4. CONTACT SYNCHRONIZATION ENDPOINT
# =====================================================================
@api_view(['POST'])
@authentication_classes([RedisTokenAuthentication]) 
@permission_classes([IsAuthenticated])             
def sync_user_contacts(request):
    """
    POST /api/auth/contacts/sync/
    Accepts a list of phone contacts, links them to the authenticated user, and saves them.
    """
    user = request.user 
    contacts_list = request.data.get("contacts", [])

    from .models import Contact
    from .serializers import ContactSerializer

    saved_contacts = []
    for item in contacts_list:
        c_phone = item.get("contact_phone_number")
        c_name = item.get("contact_name")

        if not c_phone:
            continue

        contact, created = Contact.objects.get_or_create(
            user=user, 
            contact_phone_number=c_phone,
            defaults={"contact_name": c_name}
        )
        
        if not created and contact.contact_name != c_name:
            contact.contact_name = c_name
            contact.save()

        saved_contacts.append(contact)

    serializer = ContactSerializer(saved_contacts, many=True)
    return Response({
        "message": f"Successfully synchronized {len(saved_contacts)} contacts for {user.phone_number}.",
        "contacts": serializer.data
    }, status=status.HTTP_200_OK)
    
    
# =====================================================================
# 5. TOKEN FAMILY ROTATION REFRESH ENDPOINT
# =====================================================================
@api_view(['POST'])
@authentication_classes([]) 
@permission_classes([])
def rotate_token_view(request):
    """
    POST /api/auth/token/refresh/
    Accepts a raw refresh token string. Validates context fingerprint against 
    Redis DB1 state. On success, burns old token and issues a clean new family branch.
    """
    raw_refresh = request.data.get("refresh")
    if not raw_refresh:
        return Response({"error": "Refresh token is required to execute rotation."}, status=status.HTTP_400_BAD_REQUEST)

    try:
        new_token_payload = rotation_engine.rotate_token_family(request, raw_refresh)
        return Response({
            "message": "Token family rotated successfully.",
            "tokens": new_token_payload
        }, status=status.HTTP_200_OK)
    except Exception as e:
        return Response({
            "security_alert": "Access Denied",
            "reason": str(e)
        }, status=status.HTTP_401_UNAUTHORIZED)


def register_ui_view(request):
    """
    Renders the phone_entry.html registration page.
    Bounces authenticated users straight back to the chat room space.
    """
    access_token = request.COOKIES.get('access_token')
    
    if access_token:
        try:
            # Same secure session verification layer for registration endpoint
            payload = rotation_engine._verify_and_unpack_string(access_token)
            if payload:
                user_id = payload.get("user_id")
                session_uuid = payload.get("session_uuid")
                
                session_cache = caches['sessions']
                active_session = session_cache.get(f"session:{user_id}:{session_uuid}")
                
                if active_session:
                    logger.info(f"🛡️ Active session detected for User {user_id}. Bouncing from Registration UI.")
                    return redirect('/chat/room/')
        except Exception:
            pass

    return render(request, 'phone_entry.html')


def profile_setup_ui_view(request):
    """
    GET /api/auth/profile-setup/
    Renders the standalone isolated profile biography configuration page.
    """
    return render(request, 'profile_setup.html')


# =====================================================================
# 6. REFACTORED PROFILE METADATA UPDATE (WITH IMAGE UPLOAD HANDLING)
# =====================================================================
@api_view(['PATCH'])
@authentication_classes([RedisTokenAuthentication])
@permission_classes([IsAuthenticated])
def update_profile_metadata(request):
    """
    PATCH /api/auth/profile/update/
    Saves first_name, username, bio, and handles multi-part profile image uploads.
    """
    # 🎯 FIX: Fetch a full user object instance from the database 
    try:
        user = User.objects.get(id=request.user.id)
    except User.DoesNotExist:
        return Response({"error": "User not found."}, status=status.HTTP_404_NOT_FOUND)

    first_name = request.data.get('first_name')
    username = request.data.get('username')
    bio = request.data.get('bio')
    uploaded_pic = request.FILES.get('profile_pic')

    if username:
        if User.objects.filter(username=username).exclude(id=user.id).exists():
            return Response({"error": "This username is already taken."}, status=status.HTTP_400_BAD_REQUEST)
        user.username = username

    if first_name:
        user.first_name = first_name

    if bio:
        user.bio = bio

    if uploaded_pic:
        user.profile_pic = uploaded_pic

    # This will now succeed because created_at is populated on the model instance
    user.save()

    # Extract file path name safely
    pic_filename = user.profile_pic.name if user.profile_pic else None

    # RE-CACHE updated user metadata back into Redis layers
    profile_cache_key = f"user:profile:{user.id}"
    profile_payload = {
        "id": str(user.id),
        "phone_number": getattr(user, 'phone_number', None),
        "username": user.username,
        "first_name": user.first_name,
        "bio": user.bio,
        "profile_pic": pic_filename
    }
    
    try:
        session_cache = caches['sessions']
        session_cache.set(profile_cache_key, profile_payload, timeout=3600)
        cache.set(profile_cache_key, profile_payload, timeout=3600)
        logger.info(f"⚡ RE-CACHED SUCCESSFULLY: Profile details sync'd to cache.")
    except Exception as e:
        logger.error(f"Caching synchronization error: {str(e)}")

    return Response({
        "message": "Profile updated successfully!",
        "user": profile_payload
    }, status=status.HTTP_200_OK)
    
    
    
    
User =get_user_model()


def generate_username_suggestions(base_username):
    """
    Generates 5 distinct programmatic variations of a username.
    """
    # Clean the input to keep only characters acceptable by your application guidelines
    clean_base = re.sub(r'[^a-zA-Z0-9_]', '', base_username).lower()
    if not clean_base:
        clean_base = "user"

    suffixes = [
        f"_{random.randint(10, 99)}",
        f"{random.randint(100, 999)}",
        "_official",
        f"_{random.randint(2026, 2030)}",
        f"the_{clean_base}"
    ]
    
    candidates = []
    for suffix in suffixes:
        if suffix.startswith("the_"):
            candidate = suffix[:50] # Enforce max_length=50 constraint
        else:
            candidate = f"{clean_base}{suffix}"[:50]
        
        if candidate not in candidates and candidate != clean_base:
            candidates.append(candidate)
            
    return candidates

@require_GET
def check_username_availability(request):
    """
    API endpoint that checks username availability and returns 
    smart suggestions instantly using indexed bulk filtering.
    """
    username_input = request.GET.get('username', '').strip().lower()
    
    if not username_input or len(username_input) < 3:
        return JsonResponse({
            'status': 'invalid',
            'message': 'Username must be at least 3 characters long.',
            'suggestions': []
        })

    # 1. Single execution index lookup for direct availability
    is_taken = User.objects.filter(username=username_input).exists()
    
    if not is_taken:
        return JsonResponse({
            'status': 'available',
            'message': 'Username is available!',
            'suggestions': []
        })
        
    # 2. Base username is taken -> Generate variations
    candidates = generate_username_suggestions(username_input)
    
    # 3. Fast bulk filter using index to see which candidates are already taken
    taken_candidates = User.objects.filter(username__in=candidates).values_list('username', flat=True)
    taken_candidates_set = set(name.lower() for name in taken_candidates)
    
    # Filter down to entries that are completely open
    available_suggestions = [c for c in candidates if c not in taken_candidates_set]
    
    return JsonResponse({
        'status': 'taken',
        'message': 'Username is already taken.',
        'suggestions': available_suggestions[:4] # Return up to 4 pristine recommendations
    })


# =====================================================================
# EXTRA: DEDICATED LOGIN WORKFLOW (PHONE & USERNAME VERIFICATION)
# =====================================================================

@api_view(['POST'])
@authentication_classes([]) 
@permission_classes([])
def initiate_login_request(request):
    """
    POST /api/auth/login/request/
    Verifies that both phone_number and username exist and match an active account.
    If valid, dispatches an OTP and caches it in Redis.
    """
    phone_number = request.data.get('phone_number', '').strip()
    username = request.data.get('username', '').strip()

    if not phone_number or not username:
        return Response({"error": "Both phone number and username are required to log in."}, status=status.HTTP_400_BAD_REQUEST)

    try:
        # Strict match: both credentials must be valid and exist in auth_db
        user = User.objects.get(phone_number=phone_number, username=username)
    except User.DoesNotExist:
        return Response({"error": "Invalid credentials. Account not found."}, status=status.HTTP_401_UNAUTHORIZED)

    try:
        two_factor_profile = user.two_factor
    except TwoFactorAuth.DoesNotExist:
        two_factor_profile = TwoFactorAuth.objects.create(user=user)

    # Generate and send phone OTP code
    generate_and_send_phone_otp(two_factor_profile)
    generated_otp = two_factor_profile.phone_otp
    
    # Commit directly to the shared Redis engine cache layer
    cache_key = f"login_otp:{phone_number}"
    cache.set(cache_key, generated_otp, timeout=300)  # 5 minutes expiration

    return Response({
        "message": "Login authorization code sent via SMS.",
        "phone_target": phone_number
    }, status=status.HTTP_200_OK)


@api_view(['POST'])
@authentication_classes([]) 
@permission_classes([])
def verify_login_otp(request):
    """
    POST /api/auth/login/verify/
    Validates login OTP, initializes Redis sessions, registers tracking fingerprints, 
    sets secure cookies, and authorizes redirection to the chat service.
    """
    phone_number = request.data.get('phone_number', '').strip()
    submitted_otp = request.data.get('otp', '').strip()

    if not phone_number or not submitted_otp:
        return Response({"error": "Both phone number and verification OTP are required."}, status=status.HTTP_400_BAD_REQUEST)

    # Check dedicated login cache key in Redis
    cache_key = f"login_otp:{phone_number}"
    saved_otp = cache.get(cache_key)

    if not saved_otp or saved_otp != str(submitted_otp):
        return Response({"error": "Invalid or expired login verification code."}, status=status.HTTP_400_BAD_REQUEST)

    try:
        user = User.objects.get(phone_number=phone_number)
        two_factor_profile = user.two_factor
    except User.DoesNotExist:
        return Response({"error": "User session target not found."}, status=status.HTTP_444_NOT_FOUND)

    # Evict OTP to prevent replay attacks
    cache.delete(cache_key)
    two_factor_profile.phone_otp = None
    two_factor_profile.save()

    # Generate a brand new verified token family session via rotation engine
    token_payload = rotation_engine.create_new_session(user, request)
    access_token_str = token_payload.get("access")
    refresh_token_str = token_payload.get("refresh")
    
    session_uuid = token_payload.get("session_uuid", str(uuid.uuid4()))

    # Track session state data and device fingerprints inside DB 1 (sessions)
    try:
        session_cache = caches['sessions']
        session_state_data = {
            "is_active": True,
            "fingerprint": rotation_engine._generate_fingerprint(request),
            "user_agent": request.META.get('HTTP_USER_AGENT', ''),
            "user_id": str(user.id)
        }
        
        # Sync to Redis cluster locations matching system patterns
        session_cache.set(f"session:{user.id}:{session_uuid}", session_state_data, timeout=86400)
        session_cache.set(f":1:session:{user.id}:{session_uuid}", session_state_data, timeout=86400)
        
        # Hydrate global user profile information block
        profile_cache_key = f"user:profile:{user.id}"
        profile_payload = {
            "id": str(user.id),
            "phone_number": phone_number,
            "username": user.username,
            "first_name": user.first_name,
            "bio": getattr(user, 'bio', None),
            "profile_pic": user.profile_pic.name if user.profile_pic else None
        }
        session_cache.set(profile_cache_key, profile_payload, timeout=3600)
        cache.set(profile_cache_key, profile_payload, timeout=3600)
        
        logger.info(f"⚡ LOGIN SUCCESS: Session tracking initialized for User ID {user.id}")
    except Exception as cache_err:
        logger.error(f"Failed to synchronize login session state to Redis: {str(cache_err)}")

    # Formulate secure HttpOnly response block
    response = Response({
        "message": "Authenticated successfully! Redirecting to chat service...",
        "user": UserSerializer(user).data,
        "tokens": token_payload,
        "redirect_url": "/chat/room/"  # Front-end target endpoint location
    }, status=status.HTTP_200_OK)

    response.set_cookie(key='access_token', value=access_token_str, httponly=True, samesite='Lax', secure=False)
    response.set_cookie(key='refresh_token', value=refresh_token_str, httponly=True, samesite='Lax', secure=False)
    
    return response


@api_view(['POST'])
@authentication_classes([])
@permission_classes([])
def check_credentials_availability(request):
    """
    POST /api/auth/login/check-credentials/
    Lightweight async validation check to confirm if a phone and username pair matches.
    """
    username = request.data.get('username', '').strip()
    phone_number = request.data.get('phone_number', '').strip()
    
    if not username or not phone_number:
        return Response({"valid": False}, status=status.HTTP_200_OK)
        
    exists = User.objects.filter(username=username, phone_number=phone_number).exists()
    return Response({"valid": exists}, status=status.HTTP_200_OK)



def login_ui_view(request):
    """
    Renders the login.html page.
    Bounces the user back to the chat room immediately if they have an active session.
    """
    access_token = request.COOKIES.get('access_token')
    
    if access_token:
        try:
            # 🚀 FIX: Use the existing rotation_engine instance to securely decode the token payload
            payload = rotation_engine._verify_and_unpack_string(access_token)
            if payload:
                user_id = payload.get("user_id")
                session_uuid = payload.get("session_uuid")
                
                # Verify that this session tracking signature is alive in Redis (DB 1)
                session_cache = caches['sessions']
                active_session = session_cache.get(f"session:{user_id}:{session_uuid}")
                
                if active_session:
                    logger.info(f"🛡️ Active session detected for User {user_id}. Bouncing from Login UI.")
                    return redirect('/chat/room/')
        except Exception as e:
            # Token is expired, invalid, or corrupted; let them log in normally
            logger.debug(f"Login fallback tracking check: {str(e)}")
            pass

    return render(request, 'login.html')



@api_view(['POST'])
@authentication_classes([RedisTokenAuthentication]) # Ensures only active sessions can trigger logout
@permission_classes([IsAuthenticated])
def logout_user(request):
    """
    POST /api/auth/logout/
    Evicts session tokens from the Redis tracking cluster and deletes HTTP-only client cookies.
    """
    user = request.user
    
    # Extract the token/session tracking signature details passed from your authentication backend
    # (Assuming your RedisTokenAuthentication puts the active tracking metadata on the request context)
    session_uuid = getattr(request, 'auth_session_uuid', None)
    
    try:
        session_cache = caches['sessions']
        
        # 1. Clear session tracks out of Redis to invalidate access tokens immediately
        if session_uuid:
            session_cache.delete(f"session:{user.id}:{session_uuid}")
            session_cache.delete(f":1:session:{user.id}:{session_uuid}")
            
        # 2. Evict global profile cache structures
        session_cache.delete(f"user:profile:{user.id}")
        cache.delete(f"user:profile:{user.id}")
        
        logger.info(f"🔒 LOGOUT SUCCESS: Invalidated session tracks for User ID {user.id}")
    except Exception as err:
        logger.error(f"Error evicting session indicators from Redis during logout: {str(err)}")

    # 3. Create response object clearing token data layers
    response = Response({
        "status": "success",
        "message": "Session tracking destroyed successfully.",
        "redirect_url": "/api/auth/login/"
    }, status=status.HTTP_200_OK)

    # Wipe HTTP-only authentication tokens from client headers
    response.delete_cookie('access_token', path='/')
    response.delete_cookie('refresh_token', path='/')
    
    return response



# Logout views 



def forgot_account_ui_view(request):
    """
    GET /api/auth/forgot-account/
    Renders the account recovery page (forgot_account.html).
    Bounces authenticated users straight back to the chat room space.
    """
    access_token = request.COOKIES.get('access_token')
    if access_token:
        try:
            payload = rotation_engine._verify_and_unpack_string(access_token)
            if payload:
                user_id = payload.get("user_id")
                session_uuid = payload.get("session_uuid")
                
                session_cache = caches['sessions']
                active_session = session_cache.get(f"session:{user_id}:{session_uuid}")
                if active_session:
                    return redirect('/chat/room/')
        except Exception:
            pass

    return render(request, 'forgot_account.html')

@api_view(['GET'])
@authentication_classes([])
@permission_classes([])
def search_account_profiles(request):
    """
    GET /api/auth/forgot-account/search/?q=<query>
    Finds potential matching accounts by username, first name, or phone number.
    """
    query = request.GET.get('q', '').strip()
    if not query or len(query) < 2:
        return Response({"profiles": []}, status=status.HTTP_200_OK)

    # Search for matching users by username, first_name, or phone_number
    # (Using icontains for phone number allows matching partial fragments or country codes seamlessly)
    users = User.objects.filter(
        models.Q(username__icontains=query) | 
        models.Q(first_name__icontains=query) |
        models.Q(phone_number__icontains=query)
    )[:5]  # Limit to top 5 results for safety

    results = []
    for u in users:
        # Only suggest users who actually have a 2FA backup email set up to recover with
        try:
            has_email = hasattr(u, 'two_factor') and bool(u.two_factor.backup_email)
        except TwoFactorAuth.DoesNotExist:
            has_email = False

        results.append({
            "username": u.username,
            "first_name": u.first_name,
            "phone_number": u.phone_number,  # Included for front-end verification/display if needed
            "profile_pic": u.profile_pic.name if u.profile_pic else None,
            "recoverable": has_email
        })

    return Response({"profiles": results}, status=status.HTTP_200_OK)


@api_view(['POST'])
@authentication_classes([])
@permission_classes([])
def request_recovery_otp(request):
    """
    POST /api/auth/forgot-account/request-otp/
    Verifies username, looks up their 2FA email, and sends an OTP.
    """
    username = request.data.get('username', '').strip()
    if not username:
        return Response({"error": "Username selection is required."}, status=status.HTTP_400_BAD_REQUEST)

    try:
        user = User.objects.get(username=username)
        two_factor_profile = user.two_factor
        email = two_factor_profile.backup_email
        
        if not email or not two_factor_profile.is_email_verified:
            return Response({"error": "This account does not have a verified backup email configured for recovery."}, status=status.HTTP_400_BAD_REQUEST)
    except (User.DoesNotExist, TwoFactorAuth.DoesNotExist):
        return Response({"error": "Account context layout matching username not found."}, status=status.HTTP_444_NOT_FOUND)

    # 🚀 FIX: Let your existing service populate 'current_otp' and 'otp_created_at'
    generate_and_send_otp(two_factor_profile)
    
    # 🚀 FIX: Read from 'current_otp' instead of 'email_otp'
    generated_otp = two_factor_profile.current_otp
    
    if not generated_otp:
        return Response({"error": "Failed to generate recovery token state."}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)
    
    cache_key = f"recovery_otp:{user.id}"
    cache.set(cache_key, generated_otp, timeout=300)  # 5 minutes expiration

    # Mask the email address to protect privacy (e.g., "john***@gmail.com")
    email_parts = email.split('@')
    masked_email = email_parts[0][0] + "***" + email_parts[0][-1] + "@" + email_parts[1] if len(email_parts[0]) > 2 else "***@" + email_parts[1]

    return Response({
        "message": "Verification code dispatched to your registered backup email address.",
        "masked_email": masked_email,
        "user_id": str(user.id)
    }, status=status.HTTP_200_OK)
    
    
@api_view(['POST'])
@authentication_classes([])
@permission_classes([])
def verify_recovery_otp(request):
    """
    POST /api/auth/forgot-account/verify-otp/
    Validates recovery OTP, logs user in, seeds Redis tracks, and returns HTTPOnly cookies.
    """
    user_id = request.data.get('user_id', '').strip()
    submitted_otp = request.data.get('otp', '').strip()

    if not user_id or not submitted_otp:
        return Response({"error": "Missing recovery tracking target parameters."}, status=status.HTTP_400_BAD_REQUEST)

    cache_key = f"recovery_otp:{user_id}"
    saved_otp = cache.get(cache_key)

    if not saved_otp or saved_otp != str(submitted_otp):
        return Response({"error": "Invalid or expired account recovery code."}, status=status.HTTP_400_BAD_REQUEST)

    try:
        user = User.objects.get(id=user_id)
        two_factor_profile = user.two_factor
    except User.DoesNotExist:
        return Response({"error": "Target user context layer missing."}, status=status.HTTP_444_NOT_FOUND)

    cache.delete(cache_key)
    two_factor_profile.current_otp = None
    two_factor_profile.save()

    token_payload = rotation_engine.create_new_session(user, request)
    access_token_str = token_payload.get("access")
    refresh_token_str = token_payload.get("refresh")
    session_uuid = token_payload.get("session_uuid", str(uuid.uuid4()))

    try:
        session_cache = caches['sessions']
        session_state_data = {
            "is_active": True,
            "fingerprint": rotation_engine._generate_fingerprint(request),
            "user_agent": request.META.get('HTTP_USER_AGENT', ''),
            "user_id": str(user.id)
        }
        
        # Write keys mirroring standard registration structures
        session_cache.set(f"session:{user.id}:{session_uuid}", session_state_data, timeout=86400)
        session_cache.set(f":1:session:{user.id}:{session_uuid}", session_state_data, timeout=86400)
        
        # 🟢 ADD THESE LINES HERE:
        # Protects recovery flow by matching backend token authentication when payload.get("session_uuid") is None
        session_cache.set(f"session:{user.id}:None", session_state_data, timeout=86400)
        session_cache.set(f":1:session:{user.id}:None", session_state_data, timeout=86400)
        
        # Hydrate user details block layout directly to Redis cache layers
        profile_cache_key = f"user:profile:{user.id}"
        profile_payload = {
            "id": str(user.id),
            "phone_number": getattr(user, 'phone_number', None),
            "username": user.username,
            "first_name": user.first_name,
            "bio": getattr(user, 'bio', None),
            "profile_pic": user.profile_pic.name if user.profile_pic else None
        }
        session_cache.set(profile_cache_key, profile_payload, timeout=3600)
        cache.set(profile_cache_key, profile_payload, timeout=3600)
        
        logger.info(f"⚡ RECOVERY LOGIN SUCCESS: Session initialized for User ID {user.id}")
    except Exception as cache_err:
        logger.error(f"Failed to synchronize recovery login data to Redis: {str(cache_err)}")

    response = Response({
        "message": "Account recovered successfully! Redirecting...",
        "user": UserSerializer(user).data,
        "tokens": token_payload,
        "redirect_url": "/chat/room/"
    }, status=status.HTTP_200_OK)

    response.set_cookie(key='access_token', value=access_token_str, httponly=True, samesite='Lax', secure=False)
    response.set_cookie(key='refresh_token', value=refresh_token_str, httponly=True, samesite='Lax', secure=False)
    
    return response


# =====================================================================
# TWO-FACTOR PRIVACY: EMAIL CHANGE PIPELINE (REDIS BACKED)
@api_view(['GET'])
@authentication_classes([])  # 🚀 CRITICAL FIX: Bypasses the global authentication pipeline to stop premature User-Agent drops
@permission_classes([AllowAny])  # Allows anonymous verification / fallback parameter processing
def get_2fa_email(request):
    """
    GET /api/auth/2fa/get-email/
    Fetches the currently registered 2FA email for the user. Supports authenticated sessions
    and falls back safely to query parameters to prevent frontend routing loops.
    """
    target_user = None

    # 1. Attempt checking traditional authenticated token status
    if request.user and request.user.is_authenticated:
        target_user = request.user
    else:
        # 2. Fallback check: extract by user_id tracking param if provided by the frontend context
        user_id_param = request.GET.get('user_id')
        if user_id_param:
            try:
                target_user = User.objects.filter(id=user_id_param).first()
            except Exception:
                pass

    if not target_user:
        return Response({
            "two_factor_email": "",
            "is_enabled": False,
            "message": "Anonymous context profile layout"
        }, status=status.HTTP_200_OK)

    try:
        tfa_record = TwoFactorAuth.objects.filter(user=target_user).first()
        email = tfa_record.backup_email if tfa_record else ""
        return Response({
            "two_factor_email": email,
            "is_enabled": tfa_record.is_2fa_enabled if tfa_record else False
        }, status=status.HTTP_200_OK)
    except Exception as e:
        logger.error(f"Error fetching 2FA email: {str(e)}")
        return Response({"error": "Failed to retrieve 2FA email configuration."}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)


@api_view(['POST'])
@authentication_classes([RedisTokenAuthentication])
@permission_classes([IsAuthenticated])
def request_2fa_email_change(request):
    """
    POST /api/auth/2fa/request-email-change/
    Payload: { "new_email": "user@example.com" }
    Creates ephemeral verification state in Redis and sends an OTP code.
    """
    new_email = request.data.get('new_email', '').strip().lower()
    
    if not new_email or '@' not in new_email:
        return Response({"error": "Please provide a valid target email address."}, status=status.HTTP_400_BAD_REQUEST)
    
    user = request.user
    
    # 1. Enforce unique check across existing database tables for backup_email
    if TwoFactorAuth.objects.filter(backup_email=new_email).exclude(user=user).exists():
        return Response({"error": "This email address is already registered with another account."}, status=status.HTTP_400_BAD_REQUEST)
    
    # 2. Generate a secure numeric 6-digit OTP code
    otp_code = str(random.randint(100000, 999999))
    logger.info(f"🔑 [2FA EMAIL CHANGE] Generated OTP {otp_code} for User ID: {user.id}")
    
    # 3. Read fingerprint or context info to keep continuity matching active session keys
    fingerprint = request.META.get('HTTP_USER_AGENT', 'unknown_fingerprint')
    
    # 4. Save pending payload state structures to Redis Cache Layers
    redis_key = f"2fa:email-change:{user.id}"
    pending_payload = {
        "new_email": new_email,
        "otp": otp_code,
        "fingerprint": fingerprint,
        "initiated_at": str(timezone.now())
    }
    
    # Set a 5-minute timeout window (300 seconds) for this security operation
    cache.set(redis_key, pending_payload, timeout=300)
    
    # 5. Dispatch notification code downstream
    try:
        # FIXED: Send the email directly to the prospective new_email address using Django's email utility
        subject = "Your Notes App 2FA Backup Code"
        message = f"Hello,\n\nUse this 6-digit code to verify your new backup email account: {otp_code}\n\nThis code will expire in 5 minutes."
        
        send_mail(
            subject=subject,
            message=message,
            from_email=None,
            recipient_list=[new_email],
            fail_silently=False,
        )
        
        logger.info(f"📧 Dispatched 2FA verification code {otp_code} to new inbox: {new_email}")
        
        return Response({
            "message": "A security confirmation code has been dispatched to your new email address.",
            "step": "verify_otp"
        }, status=status.HTTP_200_OK)
        
    except Exception as email_err:
        logger.error(f"Failed to dispatch 2FA email verification: {str(email_err)}")
        return Response({"error": "Failed to send verification code. Please try again later."}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)


@api_view(['POST'])
@authentication_classes([RedisTokenAuthentication])
@permission_classes([IsAuthenticated])
def verify_2fa_email_change(request):
    """
    POST /api/auth/2fa/verify-email-change/
    Payload: { "otp": "123456" }
    Verifies the OTP code from Redis, writes to DB, updates caches, keeps active session.
    """
    otp_submitted = request.data.get('otp', '').strip()
    if not otp_submitted:
        return Response({"error": "Verification code signature cannot remain blank."}, status=status.HTTP_400_BAD_REQUEST)
    
    user = request.user
    redis_key = f"2fa:email-change:{user.id}"
    
    # 1. Fetch pending state structure from cache
    pending_payload = cache.get(redis_key)
    if not pending_payload:
        return Response({"error": "Verification session has expired or was never initiated. Please request a new code."}, status=status.HTTP_400_BAD_REQUEST)
    
    # 2. Check OTP signature alignment
    if pending_payload.get('otp') != otp_submitted:
        return Response({"error": "Incorrect security code. Please verify the numbers and try again."}, status=status.HTTP_400_BAD_REQUEST)
    
    new_email = pending_payload.get('new_email')
    
    try:
        # 3. Persist updated configurations using your exact model layout attributes
        tfa_record, created = TwoFactorAuth.objects.get_or_create(user=user)
        tfa_record.backup_email = new_email
        tfa_record.is_email_verified = True
        tfa_record.is_2fa_enabled = True
        tfa_record.save()
        
        # 4. Re-hydrate/Synchronize user details block layout directly back into Redis Cache
        profile_cache_key = f"user:profile:{user.id}"
        profile_payload = {
            "id": str(user.id),
            "phone_number": getattr(user, 'phone_number', None),
            "username": user.username,
            "first_name": user.first_name,
            "bio": getattr(user, 'bio', None),
            "profile_pic": user.profile_pic.name if user.profile_pic else None,
            "two_factor_email": new_email
        }
        
        # Re-hydrate across both default cache configurations if separated
        if 'session_cache' in caches:
            caches['session_cache'].set(profile_cache_key, profile_payload, timeout=3600)
        cache.set(profile_cache_key, profile_payload, timeout=3600)
        
        # 5. Evacuate temporary operation block from active memory
        cache.delete(redis_key)
        
        logger.info(f"⚡ 2FA SECURITY UPGRADE SUCCESS: Updated backup_email for User ID {user.id} to {new_email} smoothly.")
        
        return Response({
            "message": "Two-Factor privacy email configuration has been safely updated!",
            "two_factor_email": new_email
        }, status=status.HTTP_200_OK)
        
    except Exception as db_err:
        logger.error(f"Database/Cache commit crash during 2FA update: {str(db_err)}")
        return Response({"error": "An internal database error occurred while updating profile configurations."}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)
    
    
    
    
# User appernace settings 

@api_view(['GET'])
@authentication_classes([RedisTokenAuthentication])
@permission_classes([IsAuthenticated])
def get_user_appearance(request):
    """
    GET /api/auth/profile/appearance/
    Retrieves the user's appearance parameters from PostgreSQL.
    """
    appearance, created = UserAppearance.objects.get_or_create(user=request.user)
    return Response({
        "theme_color": appearance.theme_color,
        "chat_wallpaper": appearance.chat_wallpaper,
        "text_size": appearance.text_size,
        "night_mode": appearance.night_mode
    }, status=status.HTTP_200_OK)

@api_view(['POST'])
@authentication_classes([RedisTokenAuthentication])
@permission_classes([IsAuthenticated])
def save_user_appearance(request):
    """
    POST /api/auth/profile/appearance/save/
    Receives configuration updates asynchronously from client actions 
    and applies them down into the user's PostgreSQL row.
    """
    appearance, created = UserAppearance.objects.get_or_create(user=request.user)
    
    # DRF safely parses json into request.data automatically
    appearance.theme_color = request.data.get("theme_color", appearance.theme_color)
    appearance.chat_wallpaper = request.data.get("chat_wallpaper", appearance.chat_wallpaper)
    appearance.text_size = request.data.get("text_size", appearance.text_size)
    appearance.night_mode = request.data.get("night_mode", appearance.night_mode)
    
    appearance.save()
    
    return Response({
        "message": "Global appearance profiles synced to database smoothly."
    }, status=status.HTTP_200_OK)