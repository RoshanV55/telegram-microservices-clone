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


DATABASES = {
    'default': {
        'ENGINE': 'django.db.backends.postgresql',
        'NAME': os.environ.get('AUTH_DB_NAME'),
        'USER': os.environ.get('AUTH_DB_USER'),
        'PASSWORD': os.environ.get('AUTH_DB_PASSWORD'),
        'HOST': 'telegram_auth_db_read_only',  # Bridges to the read-replica container safely
        'PORT': '5432',
    }
}
# ⚡ CHANNELS ENGINE LAYER: Broadcaster engine using Redis DB index 2
CHANNEL_LAYERS = {
    "default": {
        "BACKEND": "channels_redis.core.RedisChannelLayer",
        "CONFIG": {
            "hosts": [
                {
                    "address": "redis://telegram_session_cache:6379/0",
                    # 🛡️ FIX: Use socket_timeout instead of timeout
                    "socket_timeout": 30,
                }
            ],
            "capacity": 2000,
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


STATIC_URL = 'static/'
DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'

# 🚀 ADD THESE LINES BELOW TO MAP USER MEDIA UPLOADS
MEDIA_URL = '/media/'
MEDIA_ROOT = os.path.join(BASE_DIR, 'media')

