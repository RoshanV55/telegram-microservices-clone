import os
from django.core.asgi import get_asgi_application

# 1️⃣ FIRST: Define the settings module environment variable
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'config.settings')

# 2️⃣ SECOND: Initialize the Django ASGI application layer
django_asgi_app = get_asgi_application()

# 3️⃣ THIRD: Import Channels components safely now that settings are ready
from channels.routing import ProtocolTypeRouter, URLRouter
from channels.auth import AuthMiddlewareStack
import chat.routing

# 4️⃣ FOURTH: Core protocol router definition
application = ProtocolTypeRouter({
    # 🌐 Standard HTTP Routing
    "http": django_asgi_app,
    
    # ⚡ Real-Time WebSockets Routing
    "websocket": AuthMiddlewareStack(
        URLRouter(
            chat.routing.websocket_urlpatterns
        )
    ),
})