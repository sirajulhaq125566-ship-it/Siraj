import hashlib
import secrets
import sqlite3
from datetime import datetime, timezone
from typing import Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

DB_PATH = "social.db"

app = FastAPI(title="Mini Social Network API")

# Frontend (HTML/JS) ته اجازه ورکوي
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# ---------------------------------------------------------------- Database

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    salt TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS posts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    content TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS comments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    content TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS likes (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, post_id)
);
CREATE INDEX IF NOT EXISTS idx_comments_post ON comments(post_id);
"""


def connect():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


@app.on_event("startup")
def init_db():
    conn = connect()
    conn.executescript(SCHEMA)
    conn.commit()
    conn.close()


def get_db():
    conn = connect()
    try:
        yield conn
    finally:
        conn.close()


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# ---------------------------------------------------------------- Auth

def hash_password(password: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode(), salt.encode(), 200_000
    ).hex()


def _user_from_header(authorization: Optional[str], db):
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization[7:]
    return db.execute(
        "SELECT u.id, u.username FROM sessions s "
        "JOIN users u ON u.id = s.user_id WHERE s.token = ?",
        (token,),
    ).fetchone()


def current_user(authorization: Optional[str] = Header(None), db=Depends(get_db)):
    user = _user_from_header(authorization, db)
    if not user:
        raise HTTPException(401, "لومړی ننوځئ (Login)")
    return user


def optional_user(authorization: Optional[str] = Header(None), db=Depends(get_db)):
    return _user_from_header(authorization, db)


# ---------------------------------------------------------------- Schemas

class Credentials(BaseModel):
    username: str = Field(min_length=3, max_length=30, pattern=r"^[A-Za-z0-9_]+$")
    password: str = Field(min_length=6, max_length=100)


class TextIn(BaseModel):
    content: str = Field(min_length=1, max_length=2000)


# ---------------------------------------------------------------- Auth routes

@app.post("/api/register", status_code=201)
def register(data: Credentials, db=Depends(get_db)):
    salt = secrets.token_hex(16)
    try:
        cur = db.execute(
            "INSERT INTO users (username, password_hash, salt, created_at) "
            "VALUES (?, ?, ?, ?)",
            (data.username, hash_password(data.password, salt), salt, now()),
        )
    except sqlite3.IntegrityError:
        raise HTTPException(409, "دا یوزرنیم مخکې اخیستل شوی")
    token = secrets.token_urlsafe(32)
    db.execute(
        "INSERT INTO sessions (token, user_id, created_at) VALUES (?, ?, ?)",
        (token, cur.lastrowid, now()),
    )
    db.commit()
    return {"token": token, "user": {"id": cur.lastrowid, "username": data.username}}


@app.post("/api/login")
def login(data: Credentials, db=Depends(get_db)):
    user = db.execute(
        "SELECT * FROM users WHERE username = ?", (data.username,)
    ).fetchone()
    if not user or not secrets.compare_digest(
        user["password_hash"], hash_password(data.password, user["salt"])
    ):
        raise HTTPException(401, "یوزرنیم یا پاسورډ غلط دی")
    token = secrets.token_urlsafe(32)
    db.execute(
        "INSERT INTO sessions (token, user_id, created_at) VALUES (?, ?, ?)",
        (token, user["id"], now()),
    )
    db.commit()
    return {"token": token, "user": {"id": user["id"], "username": user["username"]}}


@app.post("/api/logout")
def logout(authorization: Optional[str] = Header(None), db=Depends(get_db),
           user=Depends(current_user)):
    db.execute("DELETE FROM sessions WHERE token = ?", (authorization[7:],))
    db.commit()
    return {"ok": True}


@app.get("/api/me")
def me(user=Depends(current_user)):
    return dict(user)


# ---------------------------------------------------------------- Posts

POST_SELECT = """
SELECT p.id, p.content, p.created_at, u.id AS user_id, u.username,
  (SELECT COUNT(*) FROM likes WHERE post_id = p.id) AS likes_count,
  (SELECT COUNT(*) FROM comments WHERE post_id = p.id) AS comments_count,
  EXISTS(SELECT 1 FROM likes WHERE post_id = p.id AND user_id = ?) AS liked_by_me
FROM posts p JOIN users u ON u.id = p.user_id
"""


def get_post_or_404(db, post_id: int, viewer_id: int):
    row = db.execute(POST_SELECT + " WHERE p.id = ?", (viewer_id, post_id)).fetchone()
    if not row:
        raise HTTPException(404, "پوسټ ونه موند شو")
    return dict(row)


@app.post("/api/posts", status_code=201)
def create_post(data: TextIn, db=Depends(get_db), user=Depends(current_user)):
    cur = db.execute(
        "INSERT INTO posts (user_id, content, created_at) VALUES (?, ?, ?)",
        (user["id"], data.content.strip(), now()),
    )
    db.commit()
    return get_post_or_404(db, cur.lastrowid, user["id"])


@app.get("/api/posts")
def list_posts(
    limit: int = Query(20, ge=1, le=50),
    offset: int = Query(0, ge=0),
    db=Depends(get_db),
    user=Depends(optional_user),
):
    viewer = user["id"] if user else 0
    rows = db.execute(
        POST_SELECT + " ORDER BY p.id DESC LIMIT ? OFFSET ?",
        (viewer, limit, offset),
    ).fetchall()
    return [dict(r) for r in rows]


@app.delete("/api/posts/{post_id}")
def delete_post(post_id: int, db=Depends(get_db), user=Depends(current_user)):
    post = db.execute("SELECT user_id FROM posts WHERE id = ?", (post_id,)).fetchone()
    if not post:
        raise HTTPException(404, "پوسټ ونه موند شو")
    if post["user_id"] != user["id"]:
        raise HTTPException(403, "یوازې خپل پوسټ حذفولی شئ")
    db.execute("DELETE FROM posts WHERE id = ?", (post_id,))
    db.commit()
    return {"ok": True}


# ---------------------------------------------------------------- Likes

@app.post("/api/posts/{post_id}/like")
def toggle_like(post_id: int, db=Depends(get_db), user=Depends(current_user)):
    get_post_or_404(db, post_id, user["id"])
    existing = db.execute(
        "SELECT 1 FROM likes WHERE user_id = ? AND post_id = ?",
        (user["id"], post_id),
    ).fetchone()
    if existing:
        db.execute(
            "DELETE FROM likes WHERE user_id = ? AND post_id = ?",
            (user["id"], post_id),
        )
    else:
        db.execute(
            "INSERT INTO likes (user_id, post_id) VALUES (?, ?)",
            (user["id"], post_id),
        )
    db.commit()
    count = db.execute(
        "SELECT COUNT(*) FROM likes WHERE post_id = ?", (post_id,)
    ).fetchone()[0]
    return {"liked": not existing, "likes_count": count}


# ---------------------------------------------------------------- Comments

@app.get("/api/posts/{post_id}/comments")
def list_comments(post_id: int, db=Depends(get_db)):
    rows = db.execute(
        "SELECT c.id, c.content, c.created_at, u.id AS user_id, u.username "
        "FROM comments c JOIN users u ON u.id = c.user_id "
        "WHERE c.post_id = ? ORDER BY c.id ASC",
        (post_id,),
    ).fetchall()
    return [dict(r) for r in rows]


@app.post("/api/posts/{post_id}/comments", status_code=201)
def add_comment(post_id: int, data: TextIn, db=Depends(get_db),
                user=Depends(current_user)):
    get_post_or_404(db, post_id, user["id"])
    cur = db.execute(
        "INSERT INTO comments (post_id, user_id, content, created_at) "
        "VALUES (?, ?, ?, ?)",
        (post_id, user["id"], data.content.strip(), now()),
    )
    db.commit()
    return {
        "id": cur.lastrowid,
        "content": data.content.strip(),
        "created_at": now(),
        "user_id": user["id"],
        "username": user["username"],
    }


@app.delete("/api/comments/{comment_id}")
def delete_comment(comment_id: int, db=Depends(get_db), user=Depends(current_user)):
    c = db.execute(
        "SELECT user_id FROM comments WHERE id = ?", (comment_id,)
    ).fetchone()
    if not c:
        raise HTTPException(404, "کمنټ ونه موند شو")
    if c["user_id"] != user["id"]:
        raise HTTPException(403, "یوازې خپل کمنټ حذفولی شئ")
    db.execute("DELETE FROM comments WHERE id = ?", (comment_id,))
    db.commit()
    return {"ok": True}
