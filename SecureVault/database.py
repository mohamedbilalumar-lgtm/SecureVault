import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent / "database" / "securevault.db"

class Database:
    def __init__(self):
        DB_PATH.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(DB_PATH)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self._init_db()

    def _init_db(self):
        self.conn.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE COLLATE NOCASE,
            password_hash TEXT NOT NULL,
            key_salt BLOB NOT NULL,
            role TEXT NOT NULL DEFAULT 'user',
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS vault_items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            website_enc TEXT NOT NULL,
            login_enc TEXT NOT NULL,
            password_enc TEXT NOT NULL,
            notes_enc TEXT,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        """)
        self.conn.commit()

    def user_count(self):
        return self.conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]

    def create_user(self, username, password_hash, key_salt, role):
        try:
            self.conn.execute(
                "INSERT INTO users(username,password_hash,key_salt,role) VALUES(?,?,?,?)",
                (username, password_hash, key_salt, role))
            self.conn.commit()
        except sqlite3.IntegrityError:
            raise ValueError("That username is already registered.")

    def get_user(self, username):
        row = self.conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        return dict(row) if row else None

    def list_users(self):
        return [dict(r) for r in self.conn.execute(
            "SELECT id, username, role, created_at FROM users ORDER BY id").fetchall()]

    def add_item(self, user_id, website, login, password, notes):
        self.conn.execute("""INSERT INTO vault_items
            (user_id,website_enc,login_enc,password_enc,notes_enc) VALUES(?,?,?,?,?)""",
            (user_id, website, login, password, notes))
        self.conn.commit()

    def get_items(self, user_id):
        return [dict(r) for r in self.conn.execute(
            "SELECT * FROM vault_items WHERE user_id=? ORDER BY updated_at DESC, id DESC",
            (user_id,)).fetchall()]

    def update_item(self, item_id, user_id, website, login, password, notes):
        self.conn.execute("""UPDATE vault_items SET website_enc=?,login_enc=?,password_enc=?,
            notes_enc=?,updated_at=CURRENT_TIMESTAMP WHERE id=? AND user_id=?""",
            (website, login, password, notes, item_id, user_id))
        self.conn.commit()

    def delete_item(self, item_id, user_id):
        self.conn.execute("DELETE FROM vault_items WHERE id=? AND user_id=?", (item_id, user_id))
        self.conn.commit()

    def item_count(self, user_id):
        return self.conn.execute("SELECT COUNT(*) FROM vault_items WHERE user_id=?", (user_id,)).fetchone()[0]

    def close(self):
        self.conn.close()
