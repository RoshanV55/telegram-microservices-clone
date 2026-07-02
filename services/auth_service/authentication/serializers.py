from rest_framework import serializers
from .models import User, TwoFactorAuth, Contact

# =====================================================================
# 1. CORE USER METADATA SERIALIZER
# =====================================================================
class UserSerializer(serializers.ModelSerializer):
    # 🚀 FIX: Explicitly handle custom url attribute generation to avoid model layout schema drift crash
    profile_pic_url = serializers.SerializerMethodField()

    class Meta:
        model = User
        fields = ['id', 'phone_number', 'username', 'bio', 'profile_pic_url', 'created_at']
        read_only_fields = ['id', 'created_at']

    # 🚀 FIX: Pull property absolute URL path cleanly out of raw core engine profile_pic media field
    def get_profile_pic_url(self, obj):
        if hasattr(obj, 'profile_pic') and obj.profile_pic:
            return obj.profile_pic.url
        return None


# =====================================================================
# 2. TWO-FACTOR PROFILE CONFIGURATION
# =====================================================================
class TwoFactorAuthSerializer(serializers.ModelSerializer):
    class Meta:
        model = TwoFactorAuth
        fields = ['backup_email', 'is_email_verified', 'is_2fa_enabled']
        read_only_fields = ['is_email_verified', 'is_2fa_enabled']


# =====================================================================
# 3. TRANSITIONAL TRANSCRIPT OTP SUBMISSION VALIDATOR
# =====================================================================
class VerifyOTPSerializer(serializers.Serializer):
    email = serializers.EmailField(required=True)
    otp = serializers.CharField(max_length=6, min_length=6, required=True)
    

# =====================================================================
# 4. ADDRESS BOOK BOOKKEEPING TRACKER
# =====================================================================
class ContactSerializer(serializers.ModelSerializer):
    class Meta:
        model = Contact
        fields = ['id', 'contact_phone_number', 'contact_name', 'created_at']
        read_only_fields = ['id', 'created_at']