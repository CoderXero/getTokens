# Get Tokens

Small Flask app that signs a user in against `https://iam.zambezirising.net/`, retrieves the access and ID tokens, and displays decoded claims for both.

## Setup

1. Create a Python 3.11+ virtual environment.
2. Install dependencies:

   ```bash
   pip install -r requirements.txt
   ```

3. Copy `.env.example` to `.env` and fill in the values, or export the same variables in your shell.

Example:

```bash
cp .env.example .env
```

## Required configuration

- `FLASK_SECRET_KEY`: Flask session secret.
- `OIDC_CLIENT_ID`: OIDC client ID registered with the provider.
- `OIDC_CLIENT_SECRET`: Optional. Leave empty for public clients using PKCE.
- `OIDC_REDIRECT_URI`: Must match the client registration callback URL.
- `OIDC_POST_LOGOUT_REDIRECT_URI`: Must be allowed by the provider for logout redirects.

## Run

```bash
source .venv/bin/activate
python3 app.py
```

The app auto-loads `.env` from the project root at startup. Then open `http://localhost:8000`.

## Notes

- The client uses the authorization code flow with PKCE.
- ID tokens are signature-verified against the provider JWKS.
- Access tokens are decoded for display only when they are JWTs. Opaque access tokens are still shown in raw form.
