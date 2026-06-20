import os
import uuid
import logging
from datetime import timedelta
from django.shortcuts import render
from django.utils import timezone
from django.views.decorators.csrf import csrf_exempt
from django.core.cache import caches

from rest_framework.decorators import api_view, authentication_classes, permission_classes
from rest_framework.response import Response
from rest_framework import status
from rest_framework.permissions import IsAuthenticated

from .models import User, TwoFactorAuth
from .serializers import UserSerializer, VerifyOTPSerializer
from .services import (
    generate_and_send_otp, 
    verify_user_otp, 
    generate_and_send_phone_otp, 
    TokenFamilyRotationEngine
)
from .auth_backend import RedisTokenAuthentication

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

    try:
        user = User.objects.get(phone_number=phone_number)
        two_factor_profile = user.two_factor
    except User.DoesNotExist:
        return Response({"error": "Verification target not found."}, status=status.HTTP_404_NOT_FOUND)

    if not two_factor_profile.phone_otp or two_factor_profile.phone_otp != str(submitted_otp):
        return Response({"error": "Invalid phone verification code."}, status=status.HTTP_400_BAD_REQUEST)

    expiry = two_factor_profile.phone_otp_created_at + timedelta(minutes=5)
    if timezone.now() > expiry:
        return Response({"error": "Verification code has expired."}, status=status.HTTP_400_BAD_REQUEST)

    two_factor_profile.phone_otp = None
    two_factor_profile.save()
    
    token_payload = rotation_engine.create_new_session(user, request)
    session_uuid = str(uuid.uuid4())
    
    if isinstance(token_payload, dict):
        token_payload["session_uuid"] = session_uuid
    
    session_cache = caches['sessions']
    cache_key = f"session:{user.id}:{session_uuid}"
    
    session_state_data = {
        "is_active": True,
        "fingerprint": rotation_engine._generate_fingerprint(request),
        "user_agent": request.META.get('HTTP_USER_AGENT', ''),
        "user_id": str(user.id)
    }
    
    session_cache.set(cache_key, session_state_data, timeout=86400)
    logger.info(f"🚀 FORCE SYNCHRONIZED: Successfully created cluster key '{cache_key}' directly in sessions DB 1")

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
    """
    POST /api/auth/2fa/verify/
    Checks if the submitted 6-digit OTP matches and falls within 5 minutes.
    """
    serializer = VerifyOTPSerializer(data=request.data)
    if not serializer.is_valid():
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
        
    return Response({
        "message": "Backup email verified successfully! Two-Factor Authentication active.",
        "is_email_verified": True
    }, status=status.HTTP_200_OK)
    
    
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
    user = request.user
    first_name = request.data.get('first_name')
    username = request.data.get('username')
    bio = request.data.get('bio')
    
    # 🚀 Intercept binary file streams from the multipart payload request instead of a string URL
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
        # 🚀 If a new image is provided, assign it to the updated image model field
        user.profile_pic = uploaded_pic

    user.save()

    # 🚀 Safely get the absolute URL format for the response block if an image is assigned
    pic_url = user.profile_pic.url if user.profile_pic else None

    return Response({
        "message": "Profile updated successfully!",
        "user": {
            "id": str(user.id),
            "phone_number": user.phone_number,
            "first_name": user.first_name,
            "username": user.username,
            "bio": user.bio,
            "profile_pic_url": pic_url
        }
    }, status=status.HTTP_200_OK)