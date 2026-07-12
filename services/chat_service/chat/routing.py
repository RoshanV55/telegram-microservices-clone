from django.urls import re_path
from . import consumers

websocket_urlpatterns = [
    re_path(r'^ws/chat/channels/(?P<channel_id>[^/]+)/$', consumers.ChannelChatConsumer.as_asgi()),
    
]