from django.db import models #type:ignore 
import uuid
from django.contrib.auth.models import AbstractBaseUser, BaseUserManager, PermissionsMixin #type:ignore

# Create your models here.
class UserManager(BaseUserManager):
    def create_user(self, phone_number, password=None, **extra_fields):
        if not phone_number:
            raise ValueError('Users must provide a phone number.')
        extra_fields.setdefault('is_active', True)
        user = self.model(phone_number=phone_number, **extra_fields)
        if password:
            user.set_password(password)
        user.save(using=self._db)
        return user

    def create_superuser(self, phone_number, password=None, **extra_fields):
        extra_fields.setdefault('is_staff', True)
        extra_fields.setdefault('is_superuser', True)
        return self.create_user(phone_number, password, **extra_fields) 
    

class User(AbstractBaseUser, PermissionsMixin):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    phone_number = models.CharField(max_length=20, unique=True, db_index=True)
    username = models.CharField(max_length=50, unique=True, null=True, blank=True)
    bio = models.TextField(max_length=500, null=True, blank=True)
    profile_pic_url = models.URLField(max_length=500, null=True, blank=True)
    
    is_active = models.BooleanField(default=True)
    is_staff = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)

    objects = UserManager()

    USERNAME_FIELD = 'phone_number'
    REQUIRED_FIELDS = []
    
class TwoFactorAuth(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    
    # 1-to-1 link ensures each user has exactly one distinct security tracking entry
    user = models.OneToOneField(User, on_delete=models.CASCADE, related_name='two_factor')
    
    backup_email = models.EmailField(max_length=255, unique=True, null=True, blank=True)
    is_email_verified = models.BooleanField(default=False)
    is_2fa_enabled = models.BooleanField(default=False)
    
    # Tracking fields needed to manage OTP expirations and storage
    current_otp = models.CharField(max_length=6, null=True, blank=True)
    otp_created_at = models.DateTimeField(null=True, blank=True)

    def __str__(self):
        return f"2FA Strategy for {self.user.phone_number}"
    
    
class Contact(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    
    # The active user who is uploading/saving this contact entry
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='contacts_saved')
    
    contact_phone_number = models.CharField(max_length=20, db_index=True)
    contact_name = models.CharField(max_length=100, null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        # Prevents a user from duplicating the exact same phone number entry twice in their contact list
        unique_together = ('user', 'contact_phone_number')