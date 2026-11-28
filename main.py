"""Auth Login & Protect: FastAPI + Supabase Auth.

Flow: client -> /auth/login -> Supabase returns a JWT -> client sends the JWT
in the Authorization header -> our middleware (a dependency) verifies it with
Supabase -> protected routes open.
"""
import os

import httpx
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, EmailStr, Field

load_dotenv()

SUPABASE_URL = os.getenv("SUPABASE_URL", "").rstrip("/")
SUPABASE_ANON_KEY = os.getenv("SUPABASE_ANON_KEY", "")

if not SUPABASE_URL or not SUPABASE_ANON_KEY:
    raise RuntimeError("Set SUPABASE_URL and SUPABASE_ANON_KEY in your .env file")

AUTH_URL = f"{SUPABASE_URL}/auth/v1"
BASE_HEADERS = {"apikey": SUPABASE_ANON_KEY, "Content-Type": "application/json"}

app = FastAPI(
    title="Auth Login & Protect API",
    description="Sign up, log in, log out, and protected routes using Supabase Auth JWTs.",
    version="1.0.0",
)

# Adds the "Authorize" button in Swagger UI (/docs)
bearer_scheme = HTTPBearer(auto_error=False, description="Paste the access_token from /auth/login")


# ---------- Schemas ----------
class Credentials(BaseModel):
    email: EmailStr
    password: str = Field(min_length=6, description="Supabase requires at least 6 characters")


# ---------- Helpers ----------
def supabase_error(resp: httpx.Response, default: str) -> HTTPException:
    """Turn a Supabase error response into a clean HTTPException."""
    try:
        body = resp.json()
        detail = body.get("msg") or body.get("error_description") or body.get("message") or default
    except ValueError:
        detail = default
    return HTTPException(status_code=resp.status_code, detail=detail)


async def get_current_user(
    creds: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> dict:
    """Auth middleware: verifies the JWT with Supabase and returns the user.

    Returns 401 if the header is missing or the token is invalid/expired.
    """
    if creds is None or creds.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or malformed Authorization header",
            headers={"WWW-Authenticate": "Bearer"},
        )
    token = creds.credentials
    async with httpx.AsyncClient(timeout=10) as client:
        resp = await client.get(
            f"{AUTH_URL}/user",
            headers={**BASE_HEADERS, "Authorization": f"Bearer {token}"},
        )
    if resp.status_code != 200:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    user = resp.json()
    user["_token"] = token  # kept so logout can revoke this session
    return user


# ---------- Auth routes ----------
@app.post("/auth/signup", status_code=201, tags=["Auth"], summary="Create a new user account")
async def signup(body: Credentials):
    async with httpx.AsyncClient(timeout=10) as client:
        resp = await client.post(
            f"{AUTH_URL}/signup",
            headers=BASE_HEADERS,
            json={"email": body.email, "password": body.password},
        )
    if resp.status_code not in (200, 201):
        raise supabase_error(resp, "Signup failed")
    data = resp.json()
    user = data.get("user", data)  # shape differs if email confirmation is on/off
    return {
        "message": "Account created. If email confirmation is enabled, check your inbox.",
        "user": {"id": user.get("id"), "email": user.get("email")},
    }


@app.post("/auth/login", tags=["Auth"], summary="Authenticate and receive a JWT")
async def login(body: Credentials):
    async with httpx.AsyncClient(timeout=10) as client:
        resp = await client.post(
            f"{AUTH_URL}/token?grant_type=password",
            headers=BASE_HEADERS,
            json={"email": body.email, "password": body.password},
        )
    if resp.status_code != 200:
        if resp.status_code in (400, 401, 422):
            raise HTTPException(status_code=401, detail="Invalid email or password")
        raise supabase_error(resp, "Login failed")
    data = resp.json()
    return {
        "access_token": data["access_token"],
        "token_type": data["token_type"],
        "expires_in": data["expires_in"],
        "refresh_token": data.get("refresh_token"),
    }


@app.post("/auth/logout", tags=["Auth"], summary="Terminate the current session")
async def logout(user: dict = Depends(get_current_user)):
    async with httpx.AsyncClient(timeout=10) as client:
        resp = await client.post(
            f"{AUTH_URL}/logout",
            headers={**BASE_HEADERS, "Authorization": f"Bearer {user['_token']}"},
        )
    if resp.status_code not in (200, 204):
        raise supabase_error(resp, "Logout failed")
    return {"message": "Logged out successfully"}


# ---------- Protected route ----------
@app.get("/protected/profile", tags=["Protected"], summary="Read the logged-in user's profile")
async def profile(user: dict = Depends(get_current_user)):
    return {
        "id": user.get("id"),
        "email": user.get("email"),
        "created_at": user.get("created_at"),
        "last_sign_in_at": user.get("last_sign_in_at"),
    }


# ---------- Public route ----------
@app.get("/public/info", tags=["Public"], summary="Read public data (no token needed)")
async def public_info():
    return {
        "name": "Auth Login & Protect API",
        "version": "1.0.0",
        "message": "This endpoint is public. Anyone can read it.",
    }
