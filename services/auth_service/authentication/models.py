import os
import uuid
from django.db import models #type:ignore 
from django.contrib.auth.models import AbstractBaseUser, BaseUserManager, PermissionsMixin #type:ignore
from .storage import OverwriteStorage  # ✨ Imported from your local storage.py file

# Helper function to name and organize uploaded files by user ID
def user_profile_pic_path(instance, filename):
    ext = filename.split('.')[-1]
    return f"profile_pics/{instance.id}.{ext}"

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
    
    # 🚀 Added first_name to support display names on the User model
    first_name = models.CharField(max_length=150, blank=True)
    bio = models.TextField(max_length=500, null=True, blank=True)
    
    # 🚀 Swapped profile_pic_url from URLField to ImageField
    profile_pic = models.ImageField(
        upload_to=user_profile_pic_path, 
        storage=OverwriteStorage(),  # ✨ Fixed: Uses your decoupled storage engine wrapper
        null=True, 
        blank=True
    )
    
    is_active = models.BooleanField(default=True)
    is_staff = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)

    objects = UserManager()

    USERNAME_FIELD = 'phone_number'
    REQUIRED_FIELDS = []
    
class TwoFactorAuth(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.OneToOneField(User, on_delete=models.CASCADE, related_name='two_factor')
    backup_email = models.EmailField(max_length=255, unique=True, null=True, blank=True)
    is_email_verified = models.BooleanField(default=False)
    is_2fa_enabled = models.BooleanField(default=False)
    
    current_otp = models.CharField(max_length=6, null=True, blank=True)
    otp_created_at = models.DateTimeField(null=True, blank=True)
    
    phone_otp = models.CharField(max_length=6, null=True, blank=True)
    phone_otp_created_at = models.DateTimeField(null=True, blank=True)

class Contact(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='contacts_saved')
    contact_phone_number = models.CharField(max_length=20, db_index=True)
    contact_name = models.CharField(max_length=100, null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        unique_together = ('user', 'contact_phone_number')
        


class UserAppearance(models.Model):
    """
    Isolated persistent storage tracking custom design preferences for the
    chat service layout. Synced asynchronously and mirrored to client-side localStorage.
    """
    NIGHT_MODE_CHOICES = [
        ('auto', 'Automatic'),
        ('manual_on', 'Always Dark'),
        ('manual_off', 'Disabled'),
    ]

    user = models.OneToOneField(
        User, 
        on_delete=models.CASCADE, 
        related_name='appearance',
        help_text="The core identity profile instance linked to these visual variables."
    )
    theme_color = models.CharField(
        max_length=10, 
        default='#5288c1',
        help_text="Hex color code sequence representing the primary accent color layout selection."
    )
    chat_wallpaper = models.CharField(
        max_length=50, 
        default='default_dark',
        help_text="Descriptor token indicating the background wallpaper configuration layer option."
    )
    text_size = models.CharField(
        max_length=10, 
        default='14px',
        help_text="CSS font scale unit defining typography size ranges across conversation bubbles."
    )
    night_mode = models.CharField(
        max_length=20, 
        choices=NIGHT_MODE_CHOICES, 
        default='manual_on',
        help_text="Automated rule defining interval handling logic cycles."
    )
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = "User Appearance Setting"
        verbose_name_plural = "User Appearance Settings"