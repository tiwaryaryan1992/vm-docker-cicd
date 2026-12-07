import os
import string
import secrets
import time

import bcrypt
import psycopg2
from psycopg2.pool import SimpleConnectionPool
import redis
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import RedirectResponse, FileResponse
from pydantic import BaseModel

# ---- Configuration (comes from environment / docker-compose .env) ----
DATABASE_URL = os.environ.get(
    "DATABASE_URL", "postgresql://postgres:postgres@db:5432/urlshortener"
)
REDIS_URL = os.environ.get("REDIS_URL", "redis://redis:6379/0")
# The public base used when building the short link shown to the user.
BASE_URL = os.environ.get("BASE_URL", "http://localhost:8000").rstrip("/")
# How long a login session lasts, in seconds (default 7 days).
SESSION_TTL = int(os.environ.get("SESSION_TTL", 7 * 24 * 3600))
COOKIE_NAME = "session"

ALPHABET = string.ascii_letters + string.digits
FRONTEND_FILE = os.path.join(os.path.dirname(__file__), "static", "index.html")

pool: SimpleConnectionPool | None = None
r: redis.Redis | None = None

app = FastAPI(title="Shortly - URL Shortener")


# ---------- Models ----------
class ShortenRequest(BaseModel):
    url: str


class AuthRequest(BaseModel):
    email: str
    password: str


# ---------- Startup / connections ----------
def _connect_with_retry(retries: int = 10, delay: float = 2.0):
    """Postgres and Redis may need a moment after the containers start."""
    global pool, r
    last_err = None
    for attempt in range(retries):
        try:
            pool = SimpleConnectionPool(1, 10, dsn=DATABASE_URL)
            r = redis.from_url(REDIS_URL, decode_responses=True)
            r.ping()
            return
        except Exception as e:  # noqa: BLE001
            last_err = e
            print(f"[startup] waiting for db/redis ({attempt + 1}/{retries}): {e}")
            time.sleep(delay)
    raise RuntimeError(f"Could not connect to db/redis: {last_err}")


def _init_db():
    conn = pool.getconn()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id            SERIAL PRIMARY KEY,
                    email         TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    created_at    TIMESTAMP DEFAULT NOW()
                );
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS urls (
                    code       VARCHAR(16) PRIMARY KEY,
                    long_url   TEXT NOT NULL,
                    user_id    INTEGER REFERENCES users(id),
                    created_at TIMESTAMP DEFAULT NOW()
                );
                """
            )
            conn.commit()
    finally:
        pool.putconn(conn)


@app.on_event("startup")
def on_startup():
    _connect_with_retry()
    _init_db()
    print("[startup] connected to Postgres + Redis, tables ready")


# ---------- Auth helpers ----------
def _hash_pw(password: str) -> str:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


def _check_pw(password: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode(), hashed.encode())
    except ValueError:
        return False


def _create_session(user_id: int) -> str:
    """Store a session in Redis (showcases Redis for session storage) and return its token."""
    token = secrets.token_urlsafe(32)
    r.setex(f"session:{token}", SESSION_TTL, str(user_id))
    return token


def _current_user(request: Request):
    """Return (user_id, email) for the logged-in user, or None."""
    token = request.cookies.get(COOKIE_NAME)
    if not token:
        return None
    user_id = r.get(f"session:{token}")
    if not user_id:
        return None
    conn = pool.getconn()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT id, email FROM users WHERE id = %s", (int(user_id),))
            row = cur.fetchone()
    finally:
        pool.putconn(conn)
    if row is None:
        return None
    return {"id": row[0], "email": row[1]}


def _require_user(request: Request):
    user = _current_user(request)
    if user is None:
        raise HTTPException(401, "Please log in first.")
    return user


# ---------- Misc ----------
def _new_code(length: int = 6) -> str:
    return "".join(secrets.choice(ALPHABET) for _ in range(length))


@app.get("/health")
def health():
    """Used by Docker's healthcheck."""
    try:
        conn = pool.getconn()
        pool.putconn(conn)
        r.ping()
        return {"status": "ok"}
    except Exception as e:  # noqa: BLE001
        raise HTTPException(status_code=503, detail=str(e))


@app.get("/")
def home():
    return FileResponse(FRONTEND_FILE)


# ---------- Auth endpoints ----------
@app.post("/api/signup")
def signup(req: AuthRequest, response: Response):
    email = req.email.strip().lower()
    if not email or "@" not in email:
        raise HTTPException(400, "A valid email is required.")
    if len(req.password) < 6:
        raise HTTPException(400, "Password must be at least 6 characters.")

    conn = pool.getconn()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT 1 FROM users WHERE email = %s", (email,))
            if cur.fetchone() is not None:
                raise HTTPException(409, "That email is already registered. Please log in.")
            cur.execute(
                "INSERT INTO users (email, password_hash) VALUES (%s, %s) RETURNING id",
                (email, _hash_pw(req.password)),
            )
            user_id = cur.fetchone()[0]
            conn.commit()
    finally:
        pool.putconn(conn)

    token = _create_session(user_id)
    response.set_cookie(
        COOKIE_NAME, token, max_age=SESSION_TTL, httponly=True, samesite="lax"
    )
    return {"email": email}


@app.post("/api/login")
def login(req: AuthRequest, response: Response):
    email = req.email.strip().lower()
    conn = pool.getconn()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT id, password_hash FROM users WHERE email = %s", (email,)
            )
            row = cur.fetchone()
    finally:
        pool.putconn(conn)

    if row is None or not _check_pw(req.password, row[1]):
        raise HTTPException(401, "Wrong email or password.")

    token = _create_session(row[0])
    response.set_cookie(
        COOKIE_NAME, token, max_age=SESSION_TTL, httponly=True, samesite="lax"
    )
    return {"email": email}


@app.post("/api/logout")
def logout(request: Request, response: Response):
    token = request.cookies.get(COOKIE_NAME)
    if token:
        r.delete(f"session:{token}")
    response.delete_cookie(COOKIE_NAME)
    return {"ok": True}


@app.get("/api/me")
def me(request: Request):
    user = _current_user(request)
    if user is None:
        raise HTTPException(401, "Not logged in.")
    return {"email": user["email"]}


# ---------- URL endpoints ----------
@app.post("/api/shorten")
def shorten(req: ShortenRequest, request: Request):
    user = _require_user(request)  # must be logged in to create links

    url = req.url.strip()
    if not (url.startswith("http://") or url.startswith("https://")):
        url = "https://" + url

    conn = pool.getconn()
    try:
        with conn.cursor() as cur:
            for _ in range(5):
                code = _new_code()
                cur.execute("SELECT 1 FROM urls WHERE code = %s", (code,))
                if cur.fetchone() is None:
                    break
            else:
                raise HTTPException(500, "could not allocate a code")

            cur.execute(
                "INSERT INTO urls (code, long_url, user_id) VALUES (%s, %s, %s)",
                (code, url, user["id"]),
            )
            conn.commit()
    finally:
        pool.putconn(conn)

    r.set(f"url:{code}", url)  # warm the cache
    return {"code": code, "short_url": f"{BASE_URL}/{code}", "long_url": url}


@app.get("/api/my-links")
def my_links(request: Request):
    user = _require_user(request)
    conn = pool.getconn()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT code, long_url, created_at FROM urls "
                "WHERE user_id = %s ORDER BY created_at DESC",
                (user["id"],),
            )
            rows = cur.fetchall()
    finally:
        pool.putconn(conn)

    return [
        {
            "code": c,
            "short_url": f"{BASE_URL}/{c}",
            "long_url": lu,
            "clicks": int(r.get(f"clicks:{c}") or 0),
        }
        for (c, lu, _created) in rows
    ]


@app.get("/{code}")
def follow(code: str):
    # 1) Try Redis first (fast path, no DB hit)
    long_url = r.get(f"url:{code}")

    # 2) Fall back to Postgres, then cache it
    if long_url is None:
        conn = pool.getconn()
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT long_url FROM urls WHERE code = %s", (code,))
                row = cur.fetchone()
        finally:
            pool.putconn(conn)
        if row is None:
            raise HTTPException(404, "This short link does not exist.")
        long_url = row[0]
        r.set(f"url:{code}", long_url)

    # count the click in Redis (cheap, no DB write)
    r.incr(f"clicks:{code}")
    return RedirectResponse(long_url, status_code=307)
