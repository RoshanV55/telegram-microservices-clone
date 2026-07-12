import os
from django.core.asgi import get_asgi_application

# 1️⃣ FIRST: Define settings context module
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'config.settings')

# 2️⃣ SECOND: Initialize Django applications stack
django_asgi_app = get_asgi_application()

# 3️⃣ THIRD: Safe components imports
from channels.routing import ProtocolTypeRouter, URLRouter
from channels.auth import AuthMiddlewareStack
import chat.routing

# 4️⃣ FOURTH: Unify routing engines
application = ProtocolTypeRouter({
    "http": django_asgi_app,
    "websocket": AuthMiddlewareStack(
        URLRouter(
            chat.routing.websocket_urlpatterns
        )
    ),
})