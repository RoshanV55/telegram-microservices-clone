from django.urls import path
from . import views

urlpatterns = [
    # 🚀 Dedicated Login Routing (Credentials Check + OTP Verification)
    path('login/', views.login_ui_view, name='login_ui'),
    path('login/request/', views.initiate_login_request, name='login_request'),
    path('login/verify/', views.verify_login_otp, name='login_verify'),
    path('login/check-credentials/', views.check_credentials_availability, name='check_credentials'),
    
    #forget Url
    path('forgot-account/', views.forgot_account_ui_view, name='forgot_account_ui'),
    path('forgot-account/search/', views.search_account_profiles, name='search_account_profiles'),
    path('forgot-account/request-otp/', views.request_recovery_otp, name='request_recovery_otp'),
    path('forgot-account/verify-otp/', views.verify_recovery_otp, name='verify_recovery_otp'),
    
    
    # 🔒 Destructive tracking endpoint
    path('logout/', views.logout_user, name='logout_action'),
    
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
    
    path('profile-setup/', views.profile_setup_ui_view, name='profile_setup_ui'),
    
    # 🚀 ACCURATE REGISTRATION UI ROUTE:
    path('register-ui/',views.register_ui_view, name='register_ui'),
    
    path('check-username/', views.check_username_availability, name='check_username'),
    
    path('2fa/get-email/', views.get_2fa_email, name='get_2fa_email'),
    path('2fa/request-email-change/', views.request_2fa_email_change, name='request_2fa_email_change'),
    path('2fa/verify-email-change/', views.verify_2fa_email_change, name='verify_2fa_email_change'),
    
    # user Appperance
    path('profile/appearance/', views.get_user_appearance, name='get_user_appearance'),
    path('profile/appearance/save/', views.save_user_appearance, name='save_user_appearance'),

]