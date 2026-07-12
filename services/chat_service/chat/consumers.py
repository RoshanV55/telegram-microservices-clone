import json
import uuid
import logging
from datetime import datetime
from channels.generic.websocket import AsyncWebsocketConsumer
from channels.db import database_sync_to_async
from django.db import connection  # 🚀 Direct lightweight connection cursor bridge
from .db import scylla_db
from .services import TokenFamilyRotationEngine  # 🚀 Import matching token engine

logger = logging.getLogger(__name__)

ONLINE_PRESENCE = {}

class ChannelChatConsumer(AsyncWebsocketConsumer):
    async def connect(self):
        self.channel_id = self.scope['url_route']['kwargs']['channel_id']
        self.room_group_name = f"chat_{self.channel_id}"
        
        self.user_id = None
        self.username = "Guest"

        # Step 1: Manually read and parse browser cookies for JWT/Signature Token Authentication
        headers = dict(self.scope.get('headers', []))
        cookie_bytes = headers.get(b'cookie', b'')
        cookie_str = cookie_bytes.decode('utf-8') if cookie_bytes else ""
        
        cookies = {}
        if cookie_str:
            for pair in cookie_str.split(';'):
                if '=' in pair:
                    k, v = pair.strip().split('=', 1)
                    cookies[k] = v

        access_token = cookies.get('access_token') or cookies.get('access')

        if access_token:
            try:
                # Strip quotes if cookies wrapped the token inside string literals
                access_token = access_token.strip('"').strip("'")

                # 🚀 Leverage token engine to decrypt/unpack the custom payload safely
                engine = TokenFamilyRotationEngine()
                payload_data = engine._verify_and_unpack_string(access_token)
                    
                if payload_data:
                    # Map properties accurately from normalized claims keys
                    user_info = payload_data.get('user') if 'user' in payload_data else payload_data
                    
                    if isinstance(user_info, str):
                        try:
                            user_info = json.loads(user_info)
                        except Exception:
                            pass

                    # Check broad variation spectrum for user identification fields
                    resolved_id = None
                    resolved_username = None
                    
                    if isinstance(user_info, dict):
                        resolved_id = user_info.get('user_id') or user_info.get('id') or user_info.get('pk')
                        resolved_username = user_info.get('username') or user_info.get('first_name') or user_info.get('name')
                    else:
                        resolved_id = user_info

                    if resolved_id:
                        self.user_id = str(resolved_id)
                        
                        # Fetch correct name from database right away using verified token ID
                        db_name = await self.get_username_from_postgres(self.user_id)
                        if db_name and db_name != "User":
                            self.username = db_name
                        elif resolved_username:
                            self.username = str(resolved_username)
                        else:
                            self.username = "User"
            except Exception as e:
                logger.error(f"WebSocket identity extraction failed: {str(e)}")

        # Step 2: Fallback to standard channels scope user if token extraction fails
        if not self.user_id or self.username in ["User", "Guest"]:
            scope_user = self.scope.get('user', None)
            if scope_user and not scope_user.is_anonymous:
                self.user_id = str(getattr(scope_user, 'id', ''))
                scope_name = getattr(scope_user, 'username', '') or getattr(scope_user, 'first_name', '')
                if scope_name:
                    self.username = scope_name

        # Step 3: Absolute fallback ONLY if not logged in at all
        if not self.user_id:
            anon_suffix = self.channel_name.split('.')[-1] if '.' in self.channel_name else str(uuid.uuid4())[:4]
            self.user_id = f"anon_{anon_suffix}"
            self.username = f"Guest {self.user_id[-4:]}"

        await self.channel_layer.group_add(self.room_group_name, self.channel_name)
        await self.accept()

        if self.room_group_name not in ONLINE_PRESENCE:
            ONLINE_PRESENCE[self.room_group_name] = set()
            
        ONLINE_PRESENCE[self.room_group_name].add(self.user_id)

        await self.channel_layer.group_send(
            self.room_group_name,
            {
                'type': 'presence_update',
                'online_count': len(ONLINE_PRESENCE[self.room_group_name])
            }
        )

        # Step 4: Stream historical messages down to the client layout immediately
        await self.stream_historical_messages()

    async def stream_historical_messages(self):
        history = await self.load_scylla_history(self.channel_id)
        for msg in history:
            sender_str = str(msg['sender_id'])
            
            if sender_str == self.user_id:
                resolved_name = self.username
            else:
                resolved_name = await self.get_username_from_postgres(sender_str)

            await self.send(text_data=json.dumps({
                'type': 'broadcast_message',
                'message_id': str(msg['message_id']),
                'sender_id': sender_str,
                'sender_name': resolved_name,
                'content': msg['content'],
                'msg_type': msg.get('msg_type', 'text'),
                'media_url': msg.get('media_url', ''),
                'created_at': msg['created_at'].isoformat()
            }))

    @database_sync_to_async
    def get_username_from_postgres(self, user_id):
        try:
            str_uuid = str(user_id).strip()
            if str_uuid.startswith("anon_") or not str_uuid:
                return "User"

            with connection.cursor() as cursor:
                cursor.execute(
                    "SELECT username, first_name, phone_number FROM authentication_user WHERE id = %s LIMIT 1;",
                    [str_uuid]
                )
                row = cursor.fetchone()

            if row:
                username, first_name, phone_number = row
                if username:
                    return username
                elif first_name:
                    return first_name
                elif phone_number:
                    return f"User ({phone_number[-4:]})"
                    
        except Exception as e:
            logger.error(f"PostgreSQL relational backup username routing bypassed safely: {str(e)}")
        return "User"

    @database_sync_to_async
    def load_scylla_history(self, channel_id):
        try:
            query = """
                SELECT message_id, sender_id, content, created_at, msg_type, media_url
                FROM telegram_chat_keyspace.channel_messages
                WHERE channel_id = %s
                LIMIT 50
            """
            rows = scylla_db.session.execute(query, [uuid.UUID(str(channel_id))])
            
            results = []
            for row in rows:
                results.append({
                    'message_id': row[0],
                    'sender_id': row[1],
                    'content': row[2],
                    'created_at': row[3],
                    'msg_type': row[4] or 'text',
                    'media_url': row[5] or ''
                })
            
            return sorted(results, key=lambda x: x['created_at'])
        except Exception as e:
            logger.error(f"ScyllaDB history stream trace failure: {str(e)}")
            return []

    async def disconnect(self, close_code):
        await self.channel_layer.group_discard(self.room_group_name, self.channel_name)
        if self.room_group_name in ONLINE_PRESENCE:
            ONLINE_PRESENCE[self.room_group_name].discard(self.user_id)
            if not ONLINE_PRESENCE[self.room_group_name]:
                del ONLINE_PRESENCE[self.room_group_name]

            await self.channel_layer.group_send(
                self.room_group_name,
                {
                    'type': 'presence_update',
                    'online_count': len(ONLINE_PRESENCE[self.room_group_name]) if self.room_group_name in ONLINE_PRESENCE else 0
                }
            )

    async def receive(self, text_data):
        try:
            data = json.loads(text_data)
        except Exception:
            return

        event_type = data.get('type')

        if event_type == 'chat_message':
            msg_content = data.get('content', '')
            msg_type = data.get('msg_type', 'text')
            media_url = data.get('media_url', '')
            
            message_uuid = uuid.uuid4()
            timestamp = datetime.utcnow()

            await self.persist_scylla_message(
                self.channel_id,
                message_uuid,
                self.user_id,
                msg_content,
                timestamp,
                msg_type,
                media_url
            )

            await self.channel_layer.group_send(
                self.room_group_name,
                {
                    'type': 'broadcast_message',
                    'message_id': str(message_uuid),
                    'sender_id': self.user_id,
                    'sender_name': self.username,
                    'content': msg_content,
                    'msg_type': msg_type,
                    'media_url': media_url,
                    'created_at': timestamp.isoformat()
                }
            )
            
        elif event_type == 'typing_status':
            await self.channel_layer.group_send(
                self.room_group_name,
                {
                    'type': 'broadcast_typing',
                    'sender_id': self.user_id,
                    'sender_name': self.username,
                    'is_typing': data.get('is_typing', False)
                }
            )

    async def broadcast_message(self, event):
        await self.send(text_data=json.dumps(event))

    async def broadcast_typing(self, event):
        await self.send(text_data=json.dumps(event))

    async def presence_update(self, event):
        await self.send(text_data=json.dumps(event))

    @database_sync_to_async
    def persist_scylla_message(self, channel_id, message_id, sender_id, content, timestamp, msg_type, media_url):
        try:
            try:
                clean_sender_uuid = uuid.UUID(str(sender_id))
            except (ValueError, TypeError, AttributeError):
                clean_sender_uuid = uuid.uuid4()
                
            query = """
                INSERT INTO telegram_chat_keyspace.channel_messages (channel_id, message_id, sender_id, content, created_at, msg_type, media_url)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
            """
            scylla_db.session.execute(query, [
                uuid.UUID(str(channel_id)),
                message_id,
                clean_sender_uuid,
                content,
                timestamp,
                msg_type,
                media_url
            ])
        except Exception as e:
            logger.error(f"ScyllaDB engine message tracking fail drop: {str(e)}")