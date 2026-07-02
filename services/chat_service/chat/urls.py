from django.urls import path
from .views import chat_room_view , chat_settings_view 
from .views import *

urlpatterns = [
    # Matches: /chat/room/ or /chat/room
    path('room/', chat_room_view, name='chat_room'),
    path('settings/', chat_settings_view, name='chat_settings'),
    path('settings/2fa-privacy/', standalone_2fa_privacy_view, name='twofactor_privacy_page'),
    
    
    path('settings/appearance/', appearance_settings_view, name='appearance_settings'),
]

