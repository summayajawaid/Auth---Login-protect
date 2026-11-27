# Auth Login & Protect API
 
A FastAPI backend that uses **Supabase Auth** for sign up, log in and log out, and protects routes by verifying the JWT sent in the `Authorization: Bearer <token>` header.
 
## Routes
 
| Method | Path | Auth | Purpose |
|---|---|---|---|
| POST | `/auth/signup` | none | Create a user account |
| POST | `/auth/login` | none | Authenticate, returns JWT access token |
| POST | `/auth/logout` | Bearer token | Terminate the session |
| GET | `/protected/profile` | Bearer token | Read the user's private profile |
| GET | `/public/info` | none | Read public data |
 
## Setup
 
1. Create a project at https://supabase.com.
2. In **Authentication -> Providers -> Email**, turn off "Confirm email" while testing (otherwise login fails until the email is confirmed).
3. In **Project Settings -> API**, copy the Project URL and the `anon` public key.
4. Install and configure:
```bash
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env            # then paste your real values into .env
uvicorn main:app --reload
```
 
5. Open Swagger UI at http://127.0.0.1:8000/docs
## Testing the flow in Swagger UI
 
1. `POST /auth/signup` with an email and password.
2. `POST /auth/login` with the same credentials, then copy the `access_token`.
3. Click **Authorize** (top right), paste the token (without the word "Bearer"), and confirm.
4. Try `GET /protected/profile`: it returns your profile (200).
5. Click **Authorize -> Logout**, then retry `/protected/profile` with no token: it returns 401.
6. `POST /auth/logout` with a valid token ends the session.
7. `GET /public/info` works with or without a token.
## How verification works
 
The `get_current_user` dependency in `main.py` reads the Bearer token and asks Supabase (`/auth/v1/user`) to validate it. Supabase checks the signature, expiry and session, so no secrets or crypto live in this codebase. Missing, invalid or expired tokens return **401**.
 
## Security notes
 
- Only the public `anon` key is used. Never commit `.env` (it is in `.gitignore`).
- Never put the `service_role` key in this project or expose it to clients.
 
