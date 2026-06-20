from django.urls import path
from . import views

urlpatterns = [
    # Upgraded Two-Step Secure Phone Auth routes
    path('register/request/', views.request_phone_otp, name='request_phone_otp'),
    path('register/verify/', views.verify_phone_otp, name='verify_phone_otp'),
    
    # 2FA Backup Email routes
    path('2fa/add-email/', views.add_backup_email, name='add_backup_email'),
    path('2fa/verify/', views.verify_email_otp, name='verify_email_otp'),

    # Contact Synchronization route
    path('contacts/sync/', views.sync_user_contacts, name='sync_user_contacts'),
    
    path('token/refresh/', views.rotate_token_view, name='token_refresh_rotation'),
    
    path('profile/update/', views.update_profile_metadata, name='profile_update'),
    
    # 🚀 ACCURATE REGISTRATION UI ROUTE:
    path('register-ui/',views.register_ui_view, name='register_ui'),
    path('profile-setup/', views.profile_setup_ui_view, name='profile_setup_ui'),
]