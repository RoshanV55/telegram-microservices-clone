from django.urls import re_path
from . import consumers

websocket_urlpatterns = [
    # Captures a room UUID from the WebSocket URL path
    re_path(r'^ws/chat/(?P<room_id>[0-9a-f-]+)/$', consumers.ChatConsumer.as_asgi()),
]