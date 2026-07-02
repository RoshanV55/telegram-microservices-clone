import os
from pathlib import Path

# Build paths inside the project like this: BASE_DIR / 'subdir'.
BASE_DIR = Path(__file__).resolve().parent.parent

# 🔐 Security credentials loaded safely from your shared environment configuration
SECRET_KEY = os.environ.get('DJANGO_CHAT_SECRET_KEY', os.environ.get('DJANGO_SECRET_KEY'))
DEBUG = os.getenv('CHAT_DEBUG_SERVICE', 'True') == 'True'

# 🚀 Crucial for Microservices: Allow incoming requests across internal Docker networks
ALLOWED_HOSTS = ['*']

# Application definition
INSTALLED_APPS = [
    'daphne',                  # 🟢 Must remain on top of everything to hijack runserver
    'channels',                # Async websocket engine components layer
    'django.contrib.auth',
    'django.contrib.contenttypes',
    'django.contrib.sessions',
    'django.contrib.staticfiles',
    'chat',                    # Your internal real-time messaging sub-module
]

MIDDLEWARE = []

ROOT_URLCONF = 'config.urls'
ASGI_APPLICATION = 'config.asgi.application'

# 🗄️ No standard relational engine needed here! 
# We interface directly with our ScyllaDB cluster node inside the WebSocket consumers.
DATABASES = {}

# ⚡ CHANNELS ENGINE LAYER: Broadcaster engine using Redis DB index 2
CHANNEL_LAYERS = {
    "default": {
        "BACKEND": "channels_redis.core.RedisChannelLayer",
        "CONFIG": {
            "hosts": [
                {
                    "address": "redis://telegram_session_cache:6379/2",
                    # 🔧 Tailor socket options to prevent drop-outs under concurrent load
                    "socket_timeout": 5,
                    "socket_connect_timeout": 5,
                    "retry_on_timeout": True,
                }
            ],
            # 🎯 Optimizes connection recycling loops without crashing pool generation
            "capacity": 1500,
            "expiry": 60,
        },
    },
}

# 🎨 TEMPLATE CONFIGURATION (Option 2: App-Encapsulated / Isolated)
TEMPLATES = [
    {
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        # DIRS stays empty because APP_DIRS handling is set to True!
        'DIRS': [], 
        'APP_DIRS': True,
        'OPTIONS': {
            'context_processors': [
                'django.template.context_processors.debug',
                'django.template.context_processors.request',
                'django.contrib.auth.context_processors.auth',
                'django.contrib.messages.context_processors.messages',
            ],
        },
    },
]

# Internationalization
LANGUAGE_CODE = 'en-us'
TIME_ZONE = 'UTC'
USE_I18N = True
USE_TZ = True

# Static files (CSS, JavaScript, Images)
STATIC_URL = 'static/'
DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'


CACHES = {
    # 🟢 PROFILE LAYER: Used for long-lived usernames, bios, and profile details
    "default": {
        "BACKEND": "django_redis.cache.RedisCache",
        "LOCATION": "redis://telegram_session_cache:6379/0",  # Maps to DB 0
        "OPTIONS": {
            "CLIENT_CLASS": "django_redis.client.DefaultClient",
        }
    },
    # 🔴 SECURITY LAYER: Used exclusively for single-use token families, fingerprints, and session states
    "sessions": {
        "BACKEND": "django_redis.cache.RedisCache",
        "LOCATION": "redis://telegram_session_cache:6379/1",  # Maps to DB 1 (Isolated)
        "OPTIONS": {
            "CLIENT_CLASS": "django_redis.client.DefaultClient",
        }
    }
}

SESSION_ENGINE = "django.contrib.sessions.backends.cache"
SESSION_CACHE_ALIAS = "sessions"