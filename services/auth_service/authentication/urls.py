from django.urls import path
from . import views

urlpatterns = [
    # Core authentication route
    path('register/', views.register_or_login_phone, name='register_or_login_phone'),
    
    # 2FA Backup Email routes
    path('2fa/add-email/', views.add_backup_email, name='add_backup_email'),
    path('2fa/verify/', views.verify_email_otp, name='verify_email_otp'),
]