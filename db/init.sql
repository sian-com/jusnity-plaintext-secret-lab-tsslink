-- 教材用の架空データだけを入れる。実在の人物・会社・認証情報は含まない。
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE ROLE lab_app LOGIN PASSWORD 'lab_app_demo_pass';

-- 管理画面（CMS）の管理者
CREATE TABLE admin_users (
    admin_id      SERIAL PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- サポートサイト・評価版ダウンロードサイトの会員（ログイン用認証情報）
-- 脆弱性：ログイン用パスワードを平文のまま保存し、管理画面にもそのまま表示している
CREATE TABLE support_members (
    member_id     SERIAL PRIMARY KEY,
    user_id       TEXT NOT NULL UNIQUE,
    display_name  TEXT NOT NULL,
    company_name  TEXT NOT NULL,
    email         TEXT NOT NULL,
    phone         TEXT NOT NULL,
    password      TEXT NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- セキュリティイベント（監査ログ）
CREATE TABLE security_events (
    event_id    BIGSERIAL PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    event_type  TEXT NOT NULL,
    actor       TEXT NOT NULL,
    target      TEXT NOT NULL,
    outcome     TEXT NOT NULL,
    source_ip   TEXT NOT NULL DEFAULT ''
);

-- セキュリティ通知の配信記録（宛先ごとに1行）
CREATE TABLE security_notifications (
    notification_id BIGSERIAL PRIMARY KEY,
    event_id        BIGINT NOT NULL,
    recipient       TEXT NOT NULL,
    channel         TEXT NOT NULL DEFAULT 'demo-mail-queue',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO admin_users (username, password_hash) VALUES
    ('lab_admin', crypt('demo-admin-pass-01', gen_salt('bf', 10)));

INSERT INTO support_members (user_id, display_name, company_name, email, phone, password) VALUES
    ('SUP-0001', '山田 太郎', 'サンプル商事株式会社（東京都サンプル区）', 'taro.yamada@example.invalid',    '090-0000-0011', 'demo-member-pass-01'),
    ('SUP-0002', '佐藤 花子', 'デモ工業株式会社（東京都サンプル区）',     'hanako.sato@example.invalid',    '090-0000-0022', 'demo-member-pass-02'),
    ('SUP-0003', '鈴木 一郎', '架空システム合同会社（東京都サンプル区）', 'ichiro.suzuki@example.invalid',  '090-0000-0033', 'demo-member-pass-03'),
    ('SUP-0004', '伊藤 美咲', 'サンプル物産株式会社（東京都サンプル区）', 'misaki.ito@example.invalid',     '090-0000-0044', 'demo-member-pass-04'),
    ('SUP-0005', '渡辺 健太', 'テスト精機株式会社（東京都サンプル区）',   'kenta.watanabe@example.invalid', '090-0000-0055', 'demo-member-pass-05');

-- 脆弱性：アプリの接続ロールに全テーブルの全権限（監査ログの UPDATE・DELETE・TRUNCATE を含む）を与えている
GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO lab_app;
GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public TO lab_app;
