import json
import uuid
from datetime import datetime
from channels.generic.websocket import AsyncWebsocketConsumer
from channels.db import database_sync_to_async  # 🎯 Import the async bridging utility
from .db import db_manager

class ChatConsumer(AsyncWebsocketConsumer):
    async def connect(self):
        self.room_id = self.scope['url_route']['kwargs']['room_id']
        self.room_group_name = f'chat_{self.room_id}'

        # Join the channel room broadcast group via Redis
        await self.channel_layer.group_add(
            self.room_group_name,
            self.channel_name
        )
        await self.accept()

    async def disconnect(self, close_code):
        # Clean up memory state tracking from Redis on close
        await self.channel_layer.group_discard(
            self.room_group_name,
            self.channel_name
        )

    # 📥 Receives raw packet strings down from the client web browser
    async def receive(self, text_data):
        data = json.loads(text_data)
        message = data.get('message', '')
        sender_id = data.get('sender_id', 0) 

        # Generation of distributed tracking primitives
        message_id = uuid.uuid1() # True type-1 TimeUUID for ScyllaDB ordering
        created_at = datetime.utcnow()

        # ⚡ 1. Safely hand off the blocking write to a background thread
        try:
            await self.persist_message(message_id, sender_id, message, created_at)
        except Exception as e:
            print(f"ScyllaDB Write Crash Exception tracking: {e}")

        # 🚀 2. Broadcast immediately without waiting on connection queues
        await self.channel_layer.group_send(
            self.room_group_name,
            {
                'type': 'chat_message',
                'message': message,
                'sender_id': sender_id,
                'message_id': str(message_id),
                'created_at': created_at.isoformat()
            }
        )

    # 📤 Dispatches the payload back out to every open browser socket loop
    async def chat_message(self, event):
        await self.send(text_data=json.dumps({
            'message': event['message'],
            'sender_id': event['sender_id'],
            'message_id': event['message_id'],
            'created_at': event['created_at']
        }))

    # 🎯 Thread worker layer to keep the main asyncio loop non-blocking
    @database_sync_to_async
    def persist_message(self, message_id, sender_id, message, created_at):
        session = db_manager.session
        query = """
            INSERT INTO messages (chat_room_id, message_id, sender_id, message_text, created_at)
            VALUES (%s, %s, %s, %s, %s)
        """
        session.execute(query, (uuid.UUID(self.room_id), message_id, int(sender_id), message, created_at))