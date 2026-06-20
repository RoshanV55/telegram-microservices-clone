from rest_framework import serializers
from .models import User, TwoFactorAuth , Contact

# Handles the core user data and login inputs
class UserSerializer(serializers.ModelSerializer):
    class Meta:
        model = User
        fields = ['id', 'phone_number', 'username', 'bio', 'profile_pic_url', 'created_at']
        read_only_fields = ['id', 'created_at']


# Handles adding a backup email and checking 2FA states
class TwoFactorAuthSerializer(serializers.ModelSerializer):
    class Meta:
        model = TwoFactorAuth
        fields = ['backup_email', 'is_email_verified', 'is_2fa_enabled']
        read_only_fields = ['is_email_verified', 'is_2fa_enabled']


# Validates incoming OTP submissions
class VerifyOTPSerializer(serializers.Serializer):
    email = serializers.EmailField(required=True)
    otp = serializers.CharField(max_length=6, min_length=6, required=True)
    

class ContactSerializer(serializers.ModelSerializer):
    class Meta:
        model = Contact
        fields = ['id', 'contact_phone_number', 'contact_name', 'created_at']
        read_only_fields = ['id', 'created_at']
        
