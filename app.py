import base64
import hashlib
import json
import os
import secrets
import time
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

import jwt
import requests
from flask import Flask, redirect, render_template, request, session, url_for
from jwt import PyJWKClient


def load_dotenv_file(path: str = ".env") -> None:
    env_path = Path(path)
    if not env_path.exists():
        return

    for raw_line in env_path.read_text().splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue

        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        os.environ.setdefault(key, value)


load_dotenv_file()


DISCOVERY_URL = os.getenv(
    "OIDC_DISCOVERY_URL",
    "https://iam.zambezirising.net/.well-known/openid-configuration",
)


app = Flask(__name__)
app.config["SECRET_KEY"] = os.getenv("FLASK_SECRET_KEY", secrets.token_hex(32))
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.getenv("FLASK_ENV") == "production"


class OIDCError(RuntimeError):
    pass


def require_env(name: str) -> str:
    value = os.getenv(name)
    if not value:
        raise OIDCError(f"Missing required environment variable: {name}")
    return value


@lru_cache(maxsize=1)
def get_provider_config() -> dict[str, Any]:
    response = requests.get(DISCOVERY_URL, timeout=10)
    response.raise_for_status()
    return response.json()


@lru_cache(maxsize=1)
def get_jwk_client() -> PyJWKClient:
    jwks_uri = get_provider_config()["jwks_uri"]
    return PyJWKClient(jwks_uri)


def build_redirect_uri() -> str:
    configured = os.getenv("OIDC_REDIRECT_URI")
    if configured:
        return configured
    return url_for("auth_callback", _external=True)


def build_post_logout_redirect_uri() -> str:
    configured = os.getenv("OIDC_POST_LOGOUT_REDIRECT_URI")
    if configured:
        return configured
    return url_for("index", _external=True)


def generate_pkce_verifier() -> str:
    return secrets.token_urlsafe(64)


def generate_pkce_challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def decode_jwt_claims(token: str) -> dict[str, Any] | None:
    parts = token.split(".")
    if len(parts) != 3:
        return None

    try:
        return jwt.decode(
            token,
            options={
                "verify_signature": False,
                "verify_exp": False,
                "verify_nbf": False,
                "verify_iat": False,
                "verify_aud": False,
                "verify_iss": False,
            },
        )
    except jwt.PyJWTError:
        return None


def verify_id_token(id_token: str, nonce: str) -> dict[str, Any]:
    provider_config = get_provider_config()
    client_id = require_env("OIDC_CLIENT_ID")
    signing_key = get_jwk_client().get_signing_key_from_jwt(id_token)
    claims = jwt.decode(
        id_token,
        signing_key.key,
        algorithms=provider_config["id_token_signing_alg_values_supported"],
        audience=client_id,
        issuer=provider_config["issuer"],
        options={"require": ["exp", "iat", "iss", "aud", "sub"]},
    )
    if claims.get("nonce") != nonce:
        raise OIDCError("ID token nonce validation failed.")
    return claims


def exchange_code_for_tokens(code: str, code_verifier: str) -> dict[str, Any]:
    provider_config = get_provider_config()
    client_id = require_env("OIDC_CLIENT_ID")
    client_secret = os.getenv("OIDC_CLIENT_SECRET")

    token_request: dict[str, str] = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": build_redirect_uri(),
        "client_id": client_id,
        "code_verifier": code_verifier,
    }
    if client_secret:
        token_request["client_secret"] = client_secret

    response = requests.post(
        provider_config["token_endpoint"],
        data=token_request,
        timeout=10,
    )
    response.raise_for_status()
    return response.json()


def build_logout_url(id_token_hint: str | None) -> str:
    provider_config = get_provider_config()
    params = {
        "post_logout_redirect_uri": build_post_logout_redirect_uri(),
    }
    if id_token_hint:
        params["id_token_hint"] = id_token_hint
    return f'{provider_config["end_session_endpoint"]}?{urlencode(params)}'


def token_summary(token: str | None) -> dict[str, Any] | None:
    if not token:
        return None

    claims = decode_jwt_claims(token)
    if claims is None:
        return {
            "is_jwt": False,
            "raw": token,
            "claims": None,
        }

    return {
        "is_jwt": True,
        "raw": token,
        "claims": claims,
    }


@app.context_processor
def inject_globals() -> dict[str, Any]:
    return {
        "pretty_json": lambda data: json.dumps(data, indent=2, sort_keys=True),
        "now": int(time.time()),
    }


@app.errorhandler(OIDCError)
def handle_oidc_error(exc: OIDCError):
    return render_template("error.html", message=str(exc)), 500


@app.get("/")
def index():
    provider_error = None
    provider_config = None
    try:
        provider_config = get_provider_config()
    except requests.RequestException as exc:
        provider_error = f"Failed to load discovery document: {exc}"

    return render_template(
        "index.html",
        provider_config=provider_config,
        provider_error=provider_error,
        user=session.get("user"),
        id_token=session.get("id_token"),
        access_token=session.get("access_token"),
        id_token_details=session.get("id_token_details"),
        access_token_details=session.get("access_token_details"),
    )


@app.get("/login")
def login():
    provider_config = get_provider_config()
    client_id = require_env("OIDC_CLIENT_ID")
    scope = os.getenv("OIDC_SCOPES", "openid profile email")

    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    code_verifier = generate_pkce_verifier()
    code_challenge = generate_pkce_challenge(code_verifier)

    session["oidc_state"] = state
    session["oidc_nonce"] = nonce
    session["oidc_code_verifier"] = code_verifier

    params = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": build_redirect_uri(),
        "scope": scope,
        "state": state,
        "nonce": nonce,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
    }
    return redirect(f'{provider_config["authorization_endpoint"]}?{urlencode(params)}')


@app.get("/callback")
def auth_callback():
    if request.args.get("error"):
        description = request.args.get("error_description", "Authorization failed.")
        return render_template("error.html", message=description), 400

    code = request.args.get("code")
    state = request.args.get("state")
    if not code or not state:
        return render_template("error.html", message="Missing code or state."), 400

    expected_state = session.pop("oidc_state", None)
    nonce = session.pop("oidc_nonce", None)
    code_verifier = session.pop("oidc_code_verifier", None)
    if state != expected_state or not nonce or not code_verifier:
        return render_template("error.html", message="OIDC state validation failed."), 400

    try:
        token_response = exchange_code_for_tokens(code, code_verifier)
        id_token = token_response["id_token"]
        access_token = token_response.get("access_token")
        id_token_claims = verify_id_token(id_token, nonce)
        access_token_details = token_summary(access_token)
        id_token_details = {
            "is_jwt": True,
            "raw": id_token,
            "claims": id_token_claims,
        }
    except (KeyError, OIDCError, jwt.PyJWTError, requests.RequestException) as exc:
        return render_template("error.html", message=f"Token processing failed: {exc}"), 400

    session["user"] = {
        "sub": id_token_claims.get("sub"),
        "name": id_token_claims.get("name"),
        "email": id_token_claims.get("email"),
        "username": id_token_claims.get("username"),
    }
    session["id_token"] = id_token
    session["access_token"] = access_token
    session["id_token_details"] = id_token_details
    session["access_token_details"] = access_token_details

    return redirect(url_for("index"))


@app.get("/logout")
def logout():
    id_token_hint = session.get("id_token")
    session.clear()
    return redirect(build_logout_url(id_token_hint))


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "8000")), debug=True)
