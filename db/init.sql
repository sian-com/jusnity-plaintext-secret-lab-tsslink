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
-- 修正：ログイン用パスワードは bcrypt（pgcrypto の crypt / gen_salt('bf')）のソルト付きハッシュだけを持つ
CREATE TABLE support_members (
    member_id     SERIAL PRIMARY KEY,
    user_id       TEXT NOT NULL UNIQUE,
    display_name  TEXT NOT NULL,
    company_name  TEXT NOT NULL,
    email         TEXT NOT NULL,
    phone         TEXT NOT NULL,
    password_hash TEXT NOT NULL,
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

INSERT INTO support_members (user_id, display_name, company_name, email, phone, password_hash) VALUES
    ('SUP-0001', '山田 太郎', 'サンプル商事株式会社（東京都サンプル区）', 'taro.yamada@example.invalid',    '090-0000-0011', crypt('demo-member-pass-01', gen_salt('bf', 10))),
    ('SUP-0002', '佐藤 花子', 'デモ工業株式会社（東京都サンプル区）',     'hanako.sato@example.invalid',    '090-0000-0022', crypt('demo-member-pass-02', gen_salt('bf', 10))),
    ('SUP-0003', '鈴木 一郎', '架空システム合同会社（東京都サンプル区）', 'ichiro.suzuki@example.invalid',  '090-0000-0033', crypt('demo-member-pass-03', gen_salt('bf', 10))),
    ('SUP-0004', '伊藤 美咲', 'サンプル物産株式会社（東京都サンプル区）', 'misaki.ito@example.invalid',     '090-0000-0044', crypt('demo-member-pass-04', gen_salt('bf', 10))),
    ('SUP-0005', '渡辺 健太', 'テスト精機株式会社（東京都サンプル区）',   'kenta.watanabe@example.invalid', '090-0000-0055', crypt('demo-member-pass-05', gen_salt('bf', 10)));

-- 修正：アプリの接続ロールは非スーパーユーザーで、必要な操作だけを許す
--   会員・管理者：ログイン照合と一覧・追加に使う SELECT と INSERT（UPDATE・DELETE なし）
--   監査ログ：INSERT と、INSERT ... RETURNING に要る event_id 列の SELECT だけ（UPDATE・DELETE・TRUNCATE なし）
--   通知：INSERT だけ
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
GRANT SELECT, INSERT ON support_members, admin_users TO lab_app;
GRANT INSERT ON security_events TO lab_app;
GRANT SELECT (event_id) ON security_events TO lab_app;
GRANT INSERT ON security_notifications TO lab_app;
GRANT USAGE ON SEQUENCE support_members_member_id_seq, admin_users_admin_id_seq,
    security_events_event_id_seq, security_notifications_notification_id_seq TO lab_app;
