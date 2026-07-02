-- 1. Create the Keyspace for the distributed chat layer
CREATE KEYSPACE IF NOT EXISTS telegram_chat 
WITH replication = {
    'class': 'SimpleStrategy', 
    'replication_factor': 3
};

USE telegram_chat;

-- 2. Table to store message history optimized for high-throughput chronological reads
-- Partitioned by channel_id so all messages in a specific chat are localized on the same shard/node
CREATE TABLE IF NOT EXISTS messages (
    channel_id text,
    message_id timeuuid,
    sender_id text,
    sender_name text,
    content text,
    media_url text,
    PRIMARY KEY (channel_id, message_id)
) WITH CLUSTERING ORDER BY (message_id DESC);

-- 3. Table to track chat metadata (Channels, Groups, or Direct Messages)
CREATE TABLE IF NOT EXISTS channels (
    channel_id text,
    channel_name text,
    created_at timestamp,
    created_by text,
    is_group boolean,
    PRIMARY KEY (channel_id)
);

-- 4. Table to track which channels a user belongs to (for inbox indexing)
-- Partitioned by user_id so fetching a user's entire chat list is extremely fast
CREATE TABLE IF NOT EXISTS user_channels (
    user_id text,
    channel_id text,
    joined_at timestamp,
    unread_count counter,
    PRIMARY KEY (user_id, channel_id)
);