-- =========================================================================
-- 📣 SERVICE SCHEMA: KEYSPACE INITIALIZATION (Replication Factor for 3 Nodes)
-- =========================================================================
CREATE KEYSPACE IF NOT EXISTS telegram_chat_keyspace
WITH replication = {
    'class': 'SimpleStrategy',
    'replication_factor': 3
};

-- =========================================================================
-- 🚫 TABLE 1: GLOBAL UNIQUENESS REGISTRY
-- =========================================================================
CREATE TABLE IF NOT EXISTS telegram_chat_keyspace.channels_by_name (
    name text,
    channel_id uuid,
    PRIMARY KEY (name)
);

-- =========================================================================
-- 📣 TABLE 2: CHANNELS MASTER METADATA (Natively supports Avatar & Invites)
-- =========================================================================
CREATE TABLE IF NOT EXISTS telegram_chat_keyspace.channels_by_id (
    channel_id uuid,
    name text,
    description text,
    creator_id uuid,
    created_at timestamp,
    avatar_url text,    -- 🚀 Integrated directly to avoid ALTER TABLE conflicts
    invite_token uuid,  -- 🚀 Integrated directly to avoid ALTER TABLE conflicts
    PRIMARY KEY (channel_id)
);

-- =========================================================================
-- 👥 TABLE 3: CHANNEL MEMBERSHIPS & PERMISSIONS
-- =========================================================================
CREATE TABLE IF NOT EXISTS telegram_chat_keyspace.channel_memberships (
    channel_id uuid,
    user_id uuid,
    username text,
    role text,
    joined_at timestamp,
    PRIMARY KEY (channel_id, user_id)
);

-- =========================================================================
-- 💬 TABLE 4: ASYNC CHANNEL STREAM MESSAGES
-- =========================================================================
CREATE TABLE IF NOT EXISTS telegram_chat_keyspace.channel_messages (
    channel_id uuid,
    message_id uuid,
    sender_id uuid,
    content text,
    created_at timestamp,
    msg_type text,   -- 🚀 Added to support media routing
    media_url text,  -- 🚀 Added to support media layout URLs
    PRIMARY KEY (channel_id, message_id)
) WITH CLUSTERING ORDER BY (message_id DESC);

-- =========================================================================
-- 🔗 NEW TABLE 5: INVITE LINK RESOLVER INDEX
-- =========================================================================
CREATE TABLE IF NOT EXISTS telegram_chat_keyspace.channels_by_invite_token (
    invite_token uuid,
    channel_id uuid,
    name text,
    PRIMARY KEY (invite_token)
);

-- =========================================================================
-- 📥 NEW TABLE 6: JOIN REQUEST APPROVAL QUEUE
-- =========================================================================
CREATE TABLE IF NOT EXISTS telegram_chat_keyspace.channel_join_requests (
    channel_id uuid,
    user_id uuid,
    username text,
    status text,          -- 'PENDING', 'APPROVED', 'REJECTED'
    requested_at timestamp,
    PRIMARY KEY (channel_id, user_id)
);