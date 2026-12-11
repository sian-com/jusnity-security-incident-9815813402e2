-- 教材用の架空データだけを入れる（実在の人物・会社・カード番号ではありません）
CREATE ROLE lab_app LOGIN PASSWORD 'lab_app_demo_pass_change_me';

-- 会員（アカウントサービスの会員情報に相当する架空データ）
CREATE TABLE lab_members (
    member_id INTEGER PRIMARY KEY,
    full_name TEXT NOT NULL,
    birth_date DATE,
    gender TEXT,
    phone TEXT,
    postal_address TEXT,
    email TEXT NOT NULL,
    newsletter_opt_in BOOLEAN NOT NULL DEFAULT FALSE
);

INSERT INTO lab_members (member_id, full_name, birth_date, gender, phone, postal_address, email, newsletter_opt_in) VALUES
    (1001, '山田 太郎', '1990-04-01', 'male',   '090-0000-0011', '東京都サンプル区1-1-1', 'taro.yamada@example.invalid', TRUE),
    (1002, '佐藤 花子', '1992-08-15', 'female', '090-0000-0022', '東京都サンプル区2-2-2', 'hanako.sato@example.invalid', FALSE),
    (1003, '鈴木 一郎', '1985-12-03', 'male',   '090-0000-0033', '東京都サンプル区3-3-3', 'ichiro.suzuki@example.invalid', TRUE),
    (1004, '高橋 次郎', '1995-02-20', NULL,     '090-0000-0044', '東京都サンプル区4-4-4', 'jiro.takahashi@example.invalid', FALSE),
    (1005, '田中 三郎', '1988-07-07', 'male',   '090-0000-0055', '東京都サンプル区5-5-5', 'saburo.tanaka@example.invalid', FALSE);

-- アプリのログインセッション（トークンは SHA-256 の値だけを持つ。デモ用の固定トークン）
CREATE TABLE lab_sessions (
    token_sha256 TEXT PRIMARY KEY,
    member_id INTEGER NOT NULL REFERENCES lab_members(member_id)
);

INSERT INTO lab_sessions (token_sha256, member_id) VALUES
    (encode(sha256('tok_demo_m1001'::bytea), 'hex'), 1001),
    (encode(sha256('tok_demo_m1002'::bytea), 'hex'), 1002),
    (encode(sha256('tok_demo_m1003'::bytea), 'hex'), 1003),
    (encode(sha256('tok_demo_m1004'::bytea), 'hex'), 1004),
    (encode(sha256('tok_demo_m1005'::bytea), 'hex'), 1005);

-- 季節商品の事前予約（予約番号は連番。カード番号は架空の「一部」だけ）
CREATE TABLE lab_reservations (
    reservation_id INTEGER PRIMARY KEY,
    member_id INTEGER NOT NULL REFERENCES lab_members(member_id),
    item_name TEXT NOT NULL,
    pickup_store_code TEXT NOT NULL,
    holder_name TEXT NOT NULL,
    holder_phone TEXT NOT NULL,
    card_number_partial TEXT NOT NULL,
    status TEXT NOT NULL
);

INSERT INTO lab_reservations (reservation_id, member_id, item_name, pickup_store_code, holder_name, holder_phone, card_number_partial, status) VALUES
    (5001, 1001, '季節のサンプル弁当A', 'ST-0101', '山田 太郎', '090-0000-0011', '************1111', 'reserved'),
    (5002, 1002, '季節のサンプルケーキB', 'ST-0102', '佐藤 花子', '090-0000-0022', '************2222', 'reserved'),
    (5003, 1003, '季節のサンプル弁当A', 'ST-0103', '鈴木 一郎', '090-0000-0033', '************3333', 'reserved'),
    (5004, 1004, '季節のサンプル菓子C', 'ST-0104', '高橋 次郎', '090-0000-0044', '************4444', 'reserved');

-- アクセス記録（個人情報の値は入れない。返した項目の「名前」だけを残す）
CREATE TABLE lab_access_events (
    event_id SERIAL PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    actor_member_id INTEGER,
    endpoint_kind TEXT NOT NULL,
    target_ref TEXT NOT NULL,
    decision TEXT NOT NULL,
    returned_fields TEXT NOT NULL DEFAULT ''
);

-- 一時的に止めた利用者
CREATE TABLE lab_blocked_actors (
    actor_member_id INTEGER PRIMARY KEY,
    reason TEXT NOT NULL,
    blocked_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO lab_app;
GRANT SELECT ON lab_members, lab_sessions, lab_reservations TO lab_app;
GRANT SELECT, INSERT ON lab_access_events, lab_blocked_actors TO lab_app;
GRANT USAGE ON SEQUENCE lab_access_events_event_id_seq TO lab_app;
