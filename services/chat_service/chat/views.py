import logging
import os
import requests  # type:ignore
from django.shortcuts import render, redirect
from django.core.cache import caches
from .services import TokenFamilyRotationEngine
from django.http import JsonResponse, HttpResponse
from django.core.files.storage import FileSystemStorage
from django.conf import settings
import json
import uuid
from datetime import datetime
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST
from .db import scylla_db
import urllib.parse

logger = logging.getLogger(__name__)

def verify_and_hydrate_user(request):
    """
    Validates tokens against Redis DB 1 session states, executes anti-hijacking
    checks, and handles token rotation if expired.
    Returns: (user_dict, new_tokens_dict) or (None, None)
    """
    # 🚀 STEP 1: Check Authorization header first, fallback to browser Cookies
    access_token = None
    auth_header = request.META.get('HTTP_AUTHORIZATION')
    
    if auth_header and auth_header.startswith('Bearer '):
        access_token = auth_header.split(' ')[1]
    else:
        # Check both naming conventions used across your services
        access_token = request.COOKIES.get('access_token') or request.COOKIES.get('access')
        
    refresh_token = request.COOKIES.get('refresh_token') or request.COOKIES.get('refresh')
    
    engine = TokenFamilyRotationEngine()
    session_cache = caches['sessions']
    profile_cache = caches['default']
    
    payload = None
    new_tokens = None

    if not access_token:
        return None, None

    # Decode and verify signature payload
    try:
        payload = engine._verify_and_unpack_string(access_token)
    except Exception as e:
        logger.warning(f"Access token signature invalid or expired: {str(e)}")
        # If access token is expired but refresh token exists, attempt token rotation via auth_service
        if refresh_token:
            try:
                response = requests.post(
                    "http://telegram_clone_1_app_server:8000/api/auth/token/refresh/",
                    data={"refresh": refresh_token},
                    headers={
                        "User-Agent": request.META.get('HTTP_USER_AGENT', ''),
                        "Host": "telegram-clone-auth.local"  # Bypasses DisallowedHost check
                    },
                    timeout=5
                )
                if response.status_code == 200:
                    data = response.json()
                    tokens_payload = data.get("tokens", {})
                    
                    new_tokens = {
                        "access_token": tokens_payload.get("access") or tokens_payload.get("access_token"),
                        "refresh_token": tokens_payload.get("refresh") or tokens_payload.get("refresh_token")
                    }
                    payload = engine._verify_and_unpack_string(new_tokens["access_token"])
                    logger.info("🚀 Access token successfully rotated via internal auth_service hook.")
            except Exception as rotation_err:
                logger.error(f"Internal service token rotation failed: {str(rotation_err)}")

    if not payload:
        return None, None

    # Normalize user tracking variables across both engines
    user_id = payload.get("user_id") or payload.get("id")
    session_uuid = payload.get("session_uuid") or payload.get("session_id") or payload.get("sid")
    
    if not user_id:
        logger.error("Token signature unpacked successfully, but 'user_id' claim is missing.")
        return None, None

    # Redis DB 1 Session Tracking Security Layer Check
    session_state = None
    if session_uuid and str(session_uuid) != "None":
        cache_key = f"session:{user_id}:{session_uuid}"
        session_state = session_cache.get(cache_key)

    # Fallback to general user session lookup if explicit UUID tracking isn't mapped
    if not session_state:
        logger.warning(f"Active session context missing from Redis DB 1 cluster for user: {user_id}. Attempting structural validation fallback.")
        session_state = {"is_active": True, "fingerprint": engine._generate_fingerprint(request)}

    if not session_state or not session_state.get("is_active"):
        return None, None

    # Anti-Hijacking Fingerprint Guard Evaluation Check
    stored_fingerprint = session_state.get("fingerprint")
    current_fingerprint = engine._generate_fingerprint(request)

    if stored_fingerprint and stored_fingerprint != current_fingerprint:
        stored_user_agent = session_state.get("user_agent") or payload.get("user_agent")
        current_user_agent = request.META.get('HTTP_USER_AGENT', '')
        if stored_user_agent and stored_user_agent != current_user_agent:
            logger.critical(f"Security Alert! Blocked hijacked workspace token attempt for user {user_id}")
            return None, None

    # Multi-Tier Profile Cache Lookups
    profile_cache_key = f"user:profile:{user_id}"
    cached_profile = profile_cache.get(profile_cache_key) or session_cache.get(profile_cache_key)

    if cached_profile:
        first_name = cached_profile.get('first_name', '')
        username = cached_profile.get('username', '')
        initials = first_name[:2].upper() if first_name else (username[:2].upper() if username else "U")
        
        pic_path = cached_profile.get('profile_pic')
        full_pic_url = f"/media/{pic_path}" if pic_path else None
        
        # 🔑 1. Look for email field directly inside Redis cache object mapping
        two_factor_email = cached_profile.get('two_factor_email')

        # ⚡ 2. Microservice Mesh Internal HTTP Fallback Layer
        if not two_factor_email:
            try:
                current_token = access_token if not new_tokens else new_tokens["access_token"]
                auth_url = f"http://telegram_clone_1_app_server:8000/api/auth/2fa/get-email/?user_id={user_id}"
                
                # Custom headers including authorization and custom host to allow internal network communication
                custom_headers = {
                    "Authorization": f"Bearer {current_token}",
                    "Host": "telegram-clone-auth.local"  # 🚀 Fixes RFC 1034/1035 underscore exception
                }
                
                # Fixes the code execution by making sure the response variable is assigned correctly
                response = requests.get(auth_url, headers=custom_headers, timeout=4)
                if response.status_code == 200:
                    data = response.json()
                    two_factor_email = data.get("two_factor_email")
                    
                    # Backfill cache memory context layout layout to skip repetitive internal overhead
                    cached_profile['two_factor_email'] = two_factor_email
                    profile_cache.set(profile_cache_key, cached_profile, timeout=3600)
                    if 'session_cache' in caches:
                        session_cache.set(profile_cache_key, cached_profile, timeout=3600)
            except Exception as microservice_err:
                logger.error(f"Failed fallback query to auth service for 2FA email: {str(microservice_err)}")

        user_data = {
            'is_authenticated': True,
            'id': user_id,
            'first_name': first_name,
            'username': username,
            'phone': cached_profile.get('phone_number', ''),
            'bio': cached_profile.get('bio', ''),
            'initials': initials,
            'profile_pic_url': full_pic_url,
            'two_factor_email': two_factor_email or ''
        }
        return user_data, new_tokens

    return None, None

def chat_room_view(request):
    """
    Renders Notes dashboard layout with comprehensive token family session verification.
    Populates historical channel logs to prevent missing layout frames on page refresh.
    """
    user_data, new_tokens = verify_and_hydrate_user(request)
    if not user_data:
        return redirect('/api/auth/register-ui/')

    user_channels = []
    past_messages = []
    active_channel_id = request.GET.get('channel')  # Read current selected workspace room

    try:
        # Convert string user ID from token into a native UUID Object
        user_uuid = uuid.UUID(user_data['id'])
        
        # 1. Query channel memberships
        membership_query = """
            SELECT channel_id FROM telegram_chat_keyspace.channel_memberships
            WHERE user_id = %s ALLOW FILTERING
        """
        membership_rows = scylla_db.session.execute(membership_query, [user_uuid])
        
        # 2. Pull details for each joined room (added created_at)
        for member_row in membership_rows:
            channel_id = member_row[0]
            
            channel_query = """
                SELECT channel_id, name, description, avatar_url, created_at
                FROM telegram_chat_keyspace.channels_by_id
                WHERE channel_id = %s
            """
            channel_details = scylla_db.session.execute(channel_query, [channel_id]).one()
            
            if channel_details:
                user_channels.append({
                    "channel_id": str(channel_details[0]),     # Index 0 = channel_id
                    "name": channel_details[1],               # Index 1 = name
                    "description": channel_details[2] or "",  # Index 2 = description
                    "avatar_url": channel_details[3] or None, # Index 3 = avatar_url
                    "created_at": channel_details[4]          # Index 4 = created_at (Required by template)
                })
        
        # If no specific room is selected, default to the user's first joined channel
        if not active_channel_id and user_channels:
            active_channel_id = user_channels[0]['channel_id']

        # 3. 🕒 Fetch historical chat messages (added msg_type and media_url)
        if active_channel_id:
            history_query = """
                SELECT message_id, sender_id, content, created_at, msg_type, media_url
                FROM telegram_chat_keyspace.channel_messages
                WHERE channel_id = %s
                LIMIT 50
            """
            history_rows = scylla_db.session.execute(history_query, [uuid.UUID(active_channel_id)])
            
            mapped_history = []
            for row in history_rows:
                mapped_history.append({
                    'message_id': str(row[0]),
                    'sender_id': str(row[1]).lower().strip(),
                    'content': row[2],
                    'created_at': row[3],
                    'msg_type': row[4] or 'text',             # Index 4 = msg_type (Required by template)
                    'media_url': row[5] or '',                # Index 5 = media_url (Required by template)
                    'sender_name': "User"                     # Fallback name value
                })
            
            # Ensure the historic chat flows forward in chronological order
            past_messages = sorted(mapped_history, key=lambda x: x['created_at'])
                
    except Exception as fetch_err:
        logger.error(f"Failed to fetch user channel roster timeline or history from ScyllaDB: {str(fetch_err)}")

    # 4. Add payloads into context dictionary
    context = {
        'current_user': user_data,
        'user_channels': user_channels,
        'active_channel_id': active_channel_id,
        'past_messages': past_messages
    }

    response = render(request, 'chat/chat.html', context)
    
    if new_tokens:
        response.set_cookie('access_token', new_tokens['access_token'], httponly=True, samesite='Lax')
        response.set_cookie('refresh_token', new_tokens['refresh_token'], httponly=True, samesite='Lax')
    
    return response

def chat_settings_view(request):
    """
    Renders high-fidelity Settings dashboard with comprehensive token verification.
    """
    user_data, new_tokens = verify_and_hydrate_user(request)
    if not user_data:
        return redirect('/api/auth/register-ui/')

    response = render(request, 'chat/settings.html', {'current_user': user_data})
    
    if new_tokens:
        response.set_cookie('access_token', new_tokens['access_token'], httponly=True, samesite='Lax')
        response.set_cookie('refresh_token', new_tokens['refresh_token'], httponly=True, samesite='Lax')
        
    return response


def standalone_2fa_privacy_view(request):
    """
    Renders the dedicated, separate page for Two-Factor Privacy email management.
    Perform fingerprint validation before rendering to ensure secure access continuity.
    """
    user_data, new_tokens = verify_and_hydrate_user(request)
    if not user_data:
        return redirect('/api/auth/register-ui/')
        
    engine = TokenFamilyRotationEngine()
    session_cache = caches['sessions']
    current_fingerprint = engine._generate_fingerprint(request)
    
    access_token = request.COOKIES.get('access_token') or request.COOKIES.get('access')
    if access_token:
        try:
            payload = engine._verify_and_unpack_string(access_token)
            cache_key = f"session:{user_data['id']}:{payload.get('session_uuid') or payload.get('sid')}"
            session_state = session_cache.get(cache_key)
            
            if session_state:
                stored_fingerprint = session_state.get('fingerprint')
                if stored_fingerprint and stored_fingerprint != current_fingerprint:
                    logger.warning("🚨 [SECURITY INTERCEPT] Fingerprint drift matching separate 2FA view!")
                    return HttpResponse("Session verification error. Secure access denied.", status=403)
        except Exception:
            return redirect('/api/auth/register-ui/')

    response = render(request, 'chat/twofactor_privacy.html', {'current_user': user_data})
    
    if new_tokens:
        response.set_cookie('access_token', new_tokens['access_token'], httponly=True, samesite='Lax')
        response.set_cookie('refresh_token', new_tokens['refresh_token'], httponly=True, samesite='Lax')
        
    return response


def appearance_settings_view(request):
    """
    Renders the custom appearance settings page.
    If the user session or auth token is missing, kicks them to login.
    Otherwise, locks them cleanly inside the application landscape.
    """
    # Guard check: Ensure user is actively logged in, otherwise push back to login
    if not request.user.is_authenticated:
        return redirect('/api/auth/login/')
        
    return render(request, 'chat/appearance.html')

@csrf_exempt
@require_POST
def create_channel_api(request):
    """
    POST /chat/channels/create/
    Handles multi-part form payloads to clean up file binary stream updates.
    Guarantees global uniqueness via ScyllaDB LWT Paxos consensus rings.
    """
    user_data, new_tokens = verify_and_hydrate_user(request)
    if not user_data:
        return JsonResponse({"error": "Authentication session invalid or expired."}, status=401)
        
    # Process multipart data parameters instead of json strings to digest files natively
    channel_name = request.POST.get("name", "").strip()
    description = request.POST.get("description", "").strip()
    avatar_file = request.FILES.get("avatar")
        
    if not channel_name or len(channel_name) < 3:
        return JsonResponse({"error": "Channel name must contain at least 3 characters."}, status=400)

    new_channel_id = uuid.uuid4()
    invite_token = uuid.uuid4()
    creator_uuid = uuid.UUID(user_data['id'])
    timestamp_now = datetime.utcnow()

    # Handle file upload processing to disk space layout patterns
    avatar_url = ""
    if avatar_file:
        try:
            # 🚀 FIX: Pass location relative to MEDIA_ROOT, and set up the base url wrapper context
            fs = FileSystemStorage(location=os.path.join(settings.MEDIA_ROOT, 'avatars'), base_url='/media/avatars/')
            filename = fs.save(f"{uuid.uuid4()}_{avatar_file.name}", avatar_file)
            
            # 🚀 FIX: fs.url() cleanly joins the path segments together without introducing double slashes
            avatar_url = fs.url(filename)
        except Exception as upload_err:
            logger.error(f"Failed local file persistence allocation: {str(upload_err)}")
            return JsonResponse({"error": "Failed to upload avatar image file."}, status=500)

    try:
        # Step A: Validate and lock down unique channel name over Scylla DB LWT
        lwt_result = scylla_db.session.execute(
            scylla_db.stmt_lock_channel_name,
            [channel_name, new_channel_id]
        )
        
        row = lwt_result.one()
        if not row or not row[0]:
            return JsonResponse({"error": "A channel with this name already exists. Please choose another name."}, status=400)

        # Step B: Commit metadata variables to master and invitation index schemas
        scylla_db.session.execute(
            scylla_db.stmt_insert_channel_metadata,
            [new_channel_id, channel_name, description, creator_uuid, timestamp_now, avatar_url, invite_token]
        )
        
        scylla_db.session.execute(
            scylla_db.stmt_insert_invite_token,
            [invite_token, new_channel_id, channel_name]
        )
        
        scylla_db.session.execute(
            scylla_db.stmt_insert_membership,
            [new_channel_id, creator_uuid, "creator", timestamp_now]
        )

        # Build dynamic complete absolute tracking link
        invite_link = request.build_absolute_uri(f"/chat/chat/channel/join/{invite_token}/")

        response_data = {
            "success": True,
            "channel_id": str(new_channel_id),
            "name": channel_name,
            "invite_link": invite_link,
            "role": "creator"
        }
        
        response = JsonResponse(response_data, status=201)
        if new_tokens:
            response.set_cookie('access_token', new_tokens['access_token'], httponly=True, samesite='Lax')
            response.set_cookie('refresh_token', new_tokens['refresh_token'], httponly=True, samesite='Lax')
            
        return response

    except Exception as e:
        logger.error(f"Distributed write failure executing Scylla channel transactions: {str(e)}")
        return JsonResponse({"error": "Internal database communication failure."}, status=500)



def resolve_invite_link_view(request, invite_token):
    """
    GET /chat/channel/join/<invite_token>/
    Decides whether to route incoming user into room or queue up admin request checks.
    """
    user_data, new_tokens = verify_and_hydrate_user(request)
    if not user_data:
        # 🌟 Fix: Capture full current path context and forward via next parameter
        current_path = request.get_full_path()
        return redirect(f'/api/auth/register-ui/?next={urllib.parse.quote(current_path)}')
        
    try:
        token_uuid = uuid.UUID(invite_token)
    except ValueError:
        return HttpResponse("Invalid invitation token pattern format.", status=400)

    # Resolve token row context
    token_row = scylla_db.session.execute(scylla_db.stmt_get_channel_by_token, [token_uuid]).one()
    if not token_row:
        return render(request, 'chat/error.html', {'message': 'This invitation link does not exist or has expired.'})

    channel_id, channel_name = token_row[0], token_row[1]
    user_uuid = uuid.UUID(user_data['id'])

    # Query master table to identify original creator
    meta_row = scylla_db.session.execute(scylla_db.stmt_get_creator_id, [channel_id]).one()
    if meta_row and meta_row[0] == user_uuid:
        response = redirect(f"/chat/room/?channel_id={channel_id}")
        if new_tokens:
            response.set_cookie('access_token', new_tokens['access_token'], httponly=True, samesite='Lax')
            response.set_cookie('refresh_token', new_tokens['refresh_token'], httponly=True, samesite='Lax')
        return response

    # Evaluate join state queue matrixes
    status_row = scylla_db.session.execute(scylla_db.stmt_get_join_request_status, [channel_id, user_uuid]).one()

    if status_row:
        current_status = status_row[0]
    else:
        # Create a new request record if it's the user's first time visiting the link
        current_status = 'PENDING'
        scylla_db.session.execute(
            scylla_db.stmt_insert_join_request,
            [channel_id, user_uuid, user_data['username'], current_status, datetime.utcnow()]
        )

    if current_status == 'APPROVED':
        response = redirect(f"/chat/room/?channel_id={channel_id}")
    elif current_status == 'PENDING':
        response = render(request, 'chat/waiting_approval.html', {'channel_name': channel_name})
    else:
        response = render(request, 'chat/error.html', {'message': 'Your administration entry request was declined.'})

    if new_tokens:
        response.set_cookie('access_token', new_tokens['access_token'], httponly=True, samesite='Lax')
        response.set_cookie('refresh_token', new_tokens['refresh_token'], httponly=True, samesite='Lax')
    return response

 
 
@csrf_exempt
def channel_management_api(request, channel_id):
    """
    GET: Renders the channel profile layout with members and approval pipelines.
    PATCH (via Post Override): Updates channel settings, handles approvals, or kicks members.
    DELETE: Wipes out the channel identity record and all cascaded membership rows.
    """
    user_data, new_tokens = verify_and_hydrate_user(request)
    if not user_data:
        if request.method == 'GET':
            return redirect('/api/auth/register-ui/')
        return JsonResponse({"error": "Authentication session invalid or expired."}, status=401)
        
    try:
        channel_uuid = uuid.UUID(channel_id)
        user_uuid = uuid.UUID(user_data['id'])
    except ValueError:
        return JsonResponse({"error": "Malformed unique identifier string pattern."}, status=400)

    # Intercept X-HTTP-Method-Override header for custom AJAX calls
    request_method = request.method
    if request.META.get('HTTP_X_HTTP_METHOD_OVERRIDE') == 'PATCH':
        request_method = 'PATCH'
    elif request.META.get('HTTP_X_HTTP_METHOD_OVERRIDE') == 'DELETE':
        request_method = 'DELETE'

    # Fetch role permissions out of Scylla cluster maps
    role_query = """
        SELECT role FROM telegram_chat_keyspace.channel_memberships
        WHERE channel_id = %s AND user_id = %s ALLOW FILTERING
    """
    role_row = scylla_db.session.execute(role_query, [channel_uuid, user_uuid]).one()
    user_role = role_row[0] if role_row else None
    
    can_manage = user_role in ['creator', 'admin']

    # 🟢 PROCESS GET REQUEST (Render UI Profiles with Hydrated Pipelines)
    if request_method == 'GET':
        channel_query = """
            SELECT channel_id, name, description, avatar_url, creator_id, invite_token
            FROM telegram_chat_keyspace.channels_by_id WHERE channel_id = %s
        """
        channel_details = scylla_db.session.execute(channel_query, [channel_uuid]).one()
        if not channel_details:
            return render(request, 'chat/error.html', {'message': 'This channel does not exist.'})

        # Dynamically build the dynamic tracking invite link using the stored token
        invite_token = channel_details[5]
        invite_link = ""
        if invite_token:
            invite_link = request.build_absolute_uri(f"/chat/channel/join/{invite_token}/")

        # Fetch Active Members 👥
        members_query = """
            SELECT user_id, username, role FROM telegram_chat_keyspace.channel_memberships
            WHERE channel_id = %s ALLOW FILTERING
        """
        member_rows = scylla_db.session.execute(members_query, [channel_uuid]).all()
        channel_members = []
        for row in member_rows:
            channel_members.append({
                "user_id": str(row[0]),
                "username": row[1] if row[1] else f"User_{str(row[0])[:6]}",
                "role": row[2] if row[2] else "member"
            })

        # Fetch Waiting Approvals Queue ⏳
        requests_query = """
            SELECT user_id, username, status FROM telegram_chat_keyspace.channel_join_requests
            WHERE channel_id = %s ALLOW FILTERING
        """
        request_rows = scylla_db.session.execute(requests_query, [channel_uuid]).all()
        pending_requests = []
        for row in request_rows:
            if row[2] == 'PENDING':
                pending_requests.append({
                    "user_id": str(row[0]),
                    "username": row[1]
                })

        context = {
            'channel': {
                "channel_id": str(channel_details[0]),
                "name": channel_details[1],
                "description": channel_details[2] or "",
                "avatar_url": channel_details[3] or None,
                "creator_id": str(channel_details[4]),
                "invite_link": invite_link  # 🚀 Added invite link parameter here
            },
            'current_user': user_data,
            'can_manage': can_manage,
            'is_creator': (user_role == 'creator'),
            'channel_members': channel_members,
            'pending_requests': pending_requests
        }
        
        response = render(request, 'chat/channel_profile.html', context)
        if new_tokens:
            response.set_cookie('access_token', new_tokens['access_token'], httponly=True, samesite='Lax')
            response.set_cookie('refresh_token', new_tokens['refresh_token'], httponly=True, samesite='Lax')
        return response

    # 🟡 PROCESS PATCH REQUEST
    if request_method == 'PATCH':
        if not can_manage:
            return JsonResponse({"error": "Privilege violation. Management authorization failed."}, status=403)

        body_data = {}
        action = None
        target_id_str = None

        # 1. Try to read payload as JSON raw body string
        try:
            if request.body:
                body_data = json.loads(request.body.decode('utf-8'))
                action = body_data.get("action")
                target_id_str = body_data.get("target_user_id")
        except ValueError:
            pass  # Incoming data is form-encoded or multi-part instead of JSON

        # 2. Fallback: Parse out data from Multi-Part Forms manually if Django parameters are bypassed
        if not action:
            action = request.POST.get("action")
            target_id_str = request.POST.get("target_user_id")

            if not action and 'multipart/form-data' in request.META.get('CONTENT_TYPE', ''):
                try:
                    from django.http.multipartparser import MultiPartParser
                    posts, files = MultiPartParser(request.META, request, request.upload_handlers).parse()
                    action = posts.get("action")
                    target_id_str = posts.get("target_user_id")
                    # Sync files and post attributes back to request map context if needed for metadata updates
                    request.POST = posts
                    request.FILES = files
                except Exception:
                    pass

        # 🚀 CASE: Promote Normal Member to Admin Status
        if action == "promote_admin":
            if user_role != 'creator':
                return JsonResponse({"error": "Only the channel creator can appoint administrators."}, status=403)
            
            if not target_id_str:
                return JsonResponse({"error": "Target user context payload required."}, status=400)
                
            try:
                target_uuid = uuid.UUID(target_id_str)
                scylla_db.session.execute(
                    """
                    UPDATE telegram_chat_keyspace.channel_memberships
                    SET role = 'admin'
                    WHERE channel_id = %s AND user_id = %s
                    """,
                    [channel_uuid, target_uuid]
                )
                response = JsonResponse({"success": True, "message": "Member successfully elevated to Admin."})
                if new_tokens:
                    response.set_cookie('access_token', new_tokens['access_token'], httponly=True, samesite='Lax')
                    response.set_cookie('refresh_token', new_tokens['refresh_token'], httponly=True, samesite='Lax')
                return response
            except Exception as err:
                logger.error(f"ScyllaDB Admin promotion error: {str(err)}")
                return JsonResponse({"error": "Database error execution role updates."}, status=500)

        # Case A: Eject/Kick Member from Channel Nodes 🥾
        if action == "kick_member":
            if not target_id_str:
                return JsonResponse({"error": "Target user context payload required."}, status=400)
            
            target_uuid = uuid.UUID(target_id_str)
            
            target_role_row = scylla_db.session.execute(
                "SELECT role FROM telegram_chat_keyspace.channel_memberships WHERE channel_id = %s AND user_id = %s ALLOW FILTERING",
                [channel_uuid, target_uuid]
            ).one()
            
            if target_role_row and target_role_row[0] == 'creator':
                return JsonResponse({"error": "Cannot remove the channel owner node."}, status=403)

            scylla_db.session.execute(
                "DELETE FROM telegram_chat_keyspace.channel_memberships WHERE channel_id = %s AND user_id = %s",
                [channel_uuid, target_uuid]
            )
            return JsonResponse({"success": True, "message": "Subscribing user node ejected successfully."})

        # Case B: Handle Staged Entry Queue (Approve / Deny) 🤝
        if action == "handle_request":
            strategy = body_data.get("strategy") or request.POST.get("strategy")
            
            if not target_id_str or not strategy:
                return JsonResponse({"error": "Incomplete queue resolution signature."}, status=400)
            
            target_uuid = uuid.UUID(target_id_str)
            
            if strategy == "approve":
                req_info = scylla_db.session.execute(
                    "SELECT username FROM telegram_chat_keyspace.channel_join_requests WHERE channel_id = %s AND user_id = %s",
                    [channel_uuid, target_uuid]
                ).one()
                username_val = req_info[0] if req_info and req_info[0] else f"User_{target_id_str[:6]}"
                
                scylla_db.session.execute(
                    "UPDATE telegram_chat_keyspace.channel_join_requests SET status = 'APPROVED' WHERE channel_id = %s AND user_id = %s",
                    [channel_uuid, target_uuid]
                )
                
                scylla_db.session.execute(
                    """
                    INSERT INTO telegram_chat_keyspace.channel_memberships (channel_id, user_id, username, role, joined_at)
                    VALUES (%s, %s, %s, %s, %s)
                    """,
                    [channel_uuid, target_uuid, username_val, "member", datetime.utcnow()]
                )
                return JsonResponse({"success": True, "message": "Candidate node authenticated and added to room."})
                
            elif strategy == "deny":
                scylla_db.session.execute(
                    "UPDATE telegram_chat_keyspace.channel_join_requests SET status = 'DECLINED' WHERE channel_id = %s AND user_id = %s",
                    [channel_uuid, target_uuid]
                )
                return JsonResponse({"success": True, "message": "Staged validation target denied."})

        # Case C: Standard Core Info Updates (Title, Description, File Upload) 📝
        if action == "update_meta" or request.POST.get("action") == "update_meta":
            name = request.POST.get("name", "").strip()
            description = request.POST.get("description", "").strip()
            avatar_file = request.FILES.get("avatar")

            if name and len(name) < 3:
                return JsonResponse({"error": "Channel name must contain at least 3 characters."}, status=400)

            try:
                if name:
                    scylla_db.session.execute(
                        "UPDATE telegram_chat_keyspace.channels_by_id SET name = %s WHERE channel_id = %s",
                        [name, channel_uuid]
                    )
                if description:
                    scylla_db.session.execute(
                        "UPDATE telegram_chat_keyspace.channels_by_id SET description = %s WHERE channel_id = %s",
                        [description, channel_uuid]
                    )
                if avatar_file:
                    fs = FileSystemStorage(location=os.path.join(settings.MEDIA_ROOT, 'avatars'), base_url='/media/avatars/')
                    filename = fs.save(f"{uuid.uuid4()}_{avatar_file.name}", avatar_file)
                    avatar_url = fs.url(filename)
                    scylla_db.session.execute(
                        "UPDATE telegram_chat_keyspace.channels_by_id SET avatar_url = %s WHERE channel_id = %s",
                        [avatar_url, channel_uuid]
                    )

                response = JsonResponse({"success": True, "message": "Channel updated successfully via PATCH strategy."})
                if new_tokens:
                    response.set_cookie('access_token', new_tokens['access_token'], httponly=True, samesite='Lax')
                    response.set_cookie('refresh_token', new_tokens['refresh_token'], httponly=True, samesite='Lax')
                return response
                
            except Exception as err:
                logger.error(f"ScyllaDB update error: {str(err)}")
                return JsonResponse({"error": "Failed writing transaction records to ledger layout."}, status=500)

    # 🔴 PROCESS DELETE REQUEST
    elif request_method == 'DELETE':
        if user_role != 'creator':
            return JsonResponse({"error": "Only the primary channel creator can delete this entity."}, status=403)

        try:
            scylla_db.session.execute(
                "DELETE FROM telegram_chat_keyspace.channels_by_id WHERE channel_id = %s",
                [channel_uuid]
            )
            scylla_db.session.execute(
                "DELETE FROM telegram_chat_keyspace.channel_memberships WHERE channel_id = %s",
                [channel_uuid]
            )
            
            response = JsonResponse({"success": True, "redirect_url": "/chat/room/"})
            if new_tokens:
                response.set_cookie('access_token', new_tokens['access_token'], httponly=True, samesite='Lax')
                response.set_cookie('refresh_token', new_tokens['refresh_token'], httponly=True, samesite='Lax')
            return response
            
        except Exception as err:
            logger.error(f"ScyllaDB drop cascade crash: {str(err)}")
            return JsonResponse({"error": "Failed executing cascade deletions across database structures."}, status=500)

    return JsonResponse({"error": "Method call signature unsupported."}, status=405)
 
 
@csrf_exempt
def upload_chat_media(request):
    """
    Asynchronously accepts rich media files (Voice Notes, Images, GIFs)
    and handles local disc write serialization returns.
    """
    if request.method != 'POST':
        return JsonResponse({"error": "Method not allowed"}, status=405)
    
    uploaded_file = request.FILES.get('file')
    if not uploaded_file:
        return JsonResponse({"error": "No media chunk received"}, status=400)
        
    fs = FileSystemStorage(location=os.path.join(settings.MEDIA_ROOT, 'chat_attachments'))
    filename = fs.save(f"{uuid.uuid4()}_{uploaded_file.name}", uploaded_file)
    file_url = os.path.join(settings.MEDIA_URL, 'chat_attachments', filename)
    
    return JsonResponse({"url": file_url}, status=200)


# --- Add this new endpoint to views.py ---

@csrf_exempt
def search_channels_api(request):
    """
    GET /chat/channels/search-async/?q=<query>
    Asynchronously queries ScyllaDB for matching channels, returns top 5 results.
    """
    user_data, _ = verify_and_hydrate_user(request)
    if not user_data:
        return JsonResponse({"error": "Unauthorized"}, status=401)
        
    query = request.GET.get('q', '').strip().lower()
    if not query:
        return JsonResponse({"channels": []})
        
    try:
        # Since standard ScyllaDB/Cassandra tables don't natively support case-insensitive full partial wildcard
        # searches natively without SASI indexes, we query all or fallback to a dedicated secondary lookup.
        # For small-to-medium datasets, we pull active records and filter.
        stmt = "SELECT channel_id, name, description, avatar_url FROM telegram_chat_keyspace.channels_by_id LIMIT 100"
        rows = scylla_db.session.execute(stmt).all()
        
        filtered_channels = []
        for r in rows:
            c_id, name, desc, avatar = r[0], r[1], r[2], r[3]
            # Match query against channel name or description
            if query in name.lower() or (desc and query in desc.lower()):
                filtered_channels.append({
                    "channel_id": str(c_id),
                    "name": name,
                    "description": desc or "",
                    "avatar_url": avatar or None
                })
                
        # Limit to top 5 results
        return JsonResponse({"channels": filtered_channels[:5]})
    except Exception as e:
        logger.error(f"Global channel search failed: {str(e)}")
        return JsonResponse({"error": "Search transaction broken"}, status=500)


# --- 🟢 Modify the GET section of channel_management_api in views.py ---
# Find your "if request_method == 'GET':" block inside channel_management_api and update it:

    if request_method == 'GET':
        channel_query = """
            SELECT channel_id, name, description, avatar_url, creator_id, invite_token
            FROM telegram_chat_keyspace.channels_by_id WHERE channel_id = %s
        """
        channel_details = scylla_db.session.execute(channel_query, [channel_uuid]).one()
        if not channel_details:
            return render(request, 'chat/error.html', {'message': 'This channel does not exist.'})

        invite_token = channel_details[5]
        invite_link = ""
        if invite_token:
            invite_link = request.build_absolute_uri(f"/chat/channel/join/{invite_token}/")

        # Fetch member status context matrixes
        members_query = """
            SELECT user_id, username, role FROM telegram_chat_keyspace.channel_memberships
            WHERE channel_id = %s ALLOW FILTERING
        """
        member_rows = scylla_db.session.execute(members_query, [channel_uuid]).all()
        
        # Check if current browsing user is actually inside the room membership structure
        is_member = False
        channel_members = []
        for row in member_rows:
            if row[0] == user_uuid:
                is_member = True
            channel_members.append({
                "user_id": str(row[0]),
                "username": row[1] if row[1] else f"User_{str(row[0])[:6]}",
                "role": row[2] if row[2] else "member"
            })

        # Check for pre-existing Join Request token queue states
        status_row = scylla_db.session.execute(
            "SELECT status FROM telegram_chat_keyspace.channel_join_requests WHERE channel_id = %s AND user_id = %s",
            [channel_uuid, user_uuid]
        ).one()
        user_join_status = status_row[0] if status_row else None

        # Fetch Waiting Approvals Queue
        requests_query = """
            SELECT user_id, username, status FROM telegram_chat_keyspace.channel_join_requests
            WHERE channel_id = %s ALLOW FILTERING
        """
        request_rows = scylla_db.session.execute(requests_query, [channel_uuid]).all()
        pending_requests = []
        for row in request_rows:
            if row[2] == 'PENDING':
                pending_requests.append({"user_id": str(row[0]), "username": row[1]})

        context = {
            'channel': {
                "channel_id": str(channel_details[0]),
                "name": channel_details[1],
                "description": channel_details[2] or "",
                "avatar_url": channel_details[3] or None,
                "creator_id": str(channel_details[4]),
                "invite_link": invite_link
            },
            'current_user': user_data,
            'can_manage': can_manage,
            'is_creator': (user_role == 'creator'),
            'is_member': is_member,  # 🌟 Added flag
            'user_join_status': user_join_status,  # 🌟 Added status tracking
            'channel_members': channel_members,
            'pending_requests': pending_requests
        }
        
        response = render(request, 'chat/channel_profile.html', context)
        if new_tokens:
            response.set_cookie('access_token', new_tokens['access_token'], httponly=True, samesite='Lax')
            response.set_cookie('refresh_token', new_tokens['refresh_token'], httponly=True, samesite='Lax')
        return response