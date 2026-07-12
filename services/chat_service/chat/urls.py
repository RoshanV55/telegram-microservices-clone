from django.urls import path
from .views import chat_room_view , chat_settings_view
from .views import *

urlpatterns = [
    # Matches: /chat/room/ or /chat/room
    path('room/', chat_room_view, name='chat_room'),
    path('settings/', chat_settings_view, name='chat_settings'),
    path('settings/2fa-privacy/', standalone_2fa_privacy_view, name='twofactor_privacy_page'),
    path('channels/create/', create_channel_api, name='create_channel_api'),
    path('channel/join/<str:invite_token>/', resolve_invite_link_view, name='resolve_invite_link'),
    path('chat/channel/<str:channel_id>/profile/', channel_management_api, name='channel_profile'),
    path('chat/media/upload/', upload_chat_media, name='upload_chat_media'),
    path('channels/search-async/', search_channels_api, name='search_channels_api'),
    
    path('settings/appearance/', appearance_settings_view, name='appearance_settings'),
]

