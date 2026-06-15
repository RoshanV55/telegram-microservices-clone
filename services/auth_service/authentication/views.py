from django.shortcuts import render

from rest_framework.decorators import api_view
from rest_framework.response import Response
from rest_framework import status
from .models import User, TwoFactorAuth
from .serializers import UserSerializer, VerifyOTPSerializer
from .services import generate_and_send_otp, verify_user_otp

# =====================================================================
# 1. CORE PHONE REGISTRATION / LOGIN ENDPOINT
# =====================================================================
@api_view(['POST'])
def register_or_login_phone(request):
    """
    POST /api/auth/register/
    Accepts a phone number. If the user doesn't exist, it creates them 
    along with their empty linked 2FA security profile structure.
    """
    phone_number = request.data.get('phone_number')
    if not phone_number:
        return Response({"error": "Phone number is required."}, status=status.HTTP_400_BAD_REQUEST)
    
    # Fetch user or create a brand new one
    user, created = User.objects.get_or_create(phone_number=phone_number)
    
    # Ensure a 2FA profile layer entry exists for them in our normalized setup
    two_factor_profile, _ = TwoFactorAuth.objects.get_or_create(user=user)
    
    serializer = UserSerializer(user)
    return Response({
        "message": "Login successful" if not created else "Registration successful",
        "user": serializer.data,
        "is_2fa_enabled": two_factor_profile.is_2fa_enabled
    }, status=status.HTTP_200_OK if not created else status.HTTP_201_CREATED)


# =====================================================================
# 2. ADD BACKUP EMAIL & TRIGGER OTP ENDPOINT
# =====================================================================
@api_view(['POST'])
def add_backup_email(request):
    """
    POST /api/auth/2fa/add-email/
    Saves an optional backup email to a user's 2FA profile, generates a 
    6-digit numeric code, and outputs it to the console log terminal.
    """
    phone_number = request.data.get('phone_number')
    backup_email = request.data.get('backup_email')
    
    if not phone_number or not backup_email:
        return Response({"error": "Both phone_number and backup_email are required."}, status=status.HTTP_400_BAD_REQUEST)
    
    try:
        user = User.objects.get(phone_number=phone_number)
        # Use the related name 'two_factor' we set in models.py
        two_factor_profile = user.two_factor
    except User.DoesNotExist:
        return Response({"error": "User profile not found."}, status=status.HTTP_404_NOT_FOUND)
    
    # Save the pending backup email address
    two_factor_profile.backup_email = backup_email
    two_factor_profile.is_email_verified = False
    two_factor_profile.save()
    
    # Generate code and simulate the email dispatch inside the terminal window
    generate_and_send_otp(two_factor_profile)
    
    return Response({
        "message": "Verification OTP sent to backup email account.",
        "email_target": backup_email
    }, status=status.HTTP_200_OK)


# =====================================================================
# 3. VERIFY OTP CODE ENDPOINT
# =====================================================================
@api_view(['POST'])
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
        two_factor_profile = TwoFactorAuth.objects.get(backup_email=email)
    except TwoFactorAuth.DoesNotExist:
        return Response({"error": "No profile matching this email address exists."}, status=status.HTTP_404_NOT_FOUND)
    
    # Execute structural 5-minute window confirmation check
    success = verify_user_otp(two_factor_profile, submitted_otp)
    
    if not success:
        return Response({"error": "Invalid or expired verification code."}, status=status.HTTP_400_BAD_REQUEST)
        
    return Response({
        "message": "Backup email verified successfully! Two-Factor Authentication active.",
        "is_email_verified": True
    }, status=status.HTTP_200_OK)
