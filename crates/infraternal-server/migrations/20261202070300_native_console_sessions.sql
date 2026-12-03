-- Console credentials can be listed and revoked apart from enrolled mesh devices (#580).
ALTER TABLE sessions ADD COLUMN native_console INTEGER NOT NULL DEFAULT 0 CHECK (native_console IN (0,1));
CREATE INDEX sessions_native_console ON sessions(user_id,login_sequence) WHERE native_console=1;
