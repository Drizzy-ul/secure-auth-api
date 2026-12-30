"""FastAPI main application entry point with security middleware, headers, and rate limiting."""

from contextlib import asynccontextmanager
import html
from typing import AsyncGenerator
from fastapi import FastAPI, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware
from starlette.middleware.base import BaseHTTPMiddleware

from app.api.v1.api import api_router
from app.config import settings
from app.core.rate_limit import limiter
from app.db.session import init_db


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """
    Injects enterprise-grade HTTP security response headers
    to defend against clickjacking, MIME-sniffing, XSS, and caching of sensitive tokens.
    """
    async def dispatch(self, request: Request, call_next):
        response: Response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=(), payment=()"
        if request.url.path in ("/", f"{settings.API_V1_STR}/docs", f"{settings.API_V1_STR}/redoc"):
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; "
                "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
                "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
                "img-src 'self' data: https://fastapi.tiangolo.com; "
                "frame-ancestors 'none';"
            )
        else:
            response.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none';"
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"
        return response


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """Lifespan context initializing database schema upon startup."""
    await init_db()
    yield


app = FastAPI(
    title=settings.PROJECT_NAME,
    version=settings.VERSION,
    description=(
        "Production-grade, reusable security API featuring TOTP Multi-Factor Authentication, "
        "hierarchical Role-Based Access Control (Least Privilege), cryptographically signed JWT tokens "
        "with refresh rotation, sliding-window rate limiting, and OWASP compliance defenses."
    ),
    openapi_url=f"{settings.API_V1_STR}/openapi.json" if settings.ENABLE_DOCS else None,
    docs_url=f"{settings.API_V1_STR}/docs" if settings.ENABLE_DOCS else None,
    redoc_url=f"{settings.API_V1_STR}/redoc" if settings.ENABLE_DOCS else None,
    lifespan=lifespan,
)

# Attach SlowAPI rate limiter & global middleware for default route limits
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
app.add_middleware(SlowAPIMiddleware)

# Add Security Headers Middleware (wraps SlowAPI so 429 responses also include security headers)
app.add_middleware(SecurityHeadersMiddleware)

# Add CORS Middleware (never combine wildcard '*' origin with allow_credentials=True)
_cors_has_wildcard = "*" in settings.CORS_ORIGINS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"] if _cors_has_wildcard else settings.CORS_ORIGINS,
    allow_credentials=not _cors_has_wildcard,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "Accept", "Origin", "X-Requested-With"],
)

# Mount API Routers
app.include_router(api_router, prefix=settings.API_V1_STR)


@app.get("/health", tags=["Health"], status_code=status.HTTP_200_OK)
async def health_check():
    """Health check endpoint."""
    return {"status": "healthy", "project": settings.PROJECT_NAME, "version": settings.VERSION}


@app.get("/", tags=["Root"], response_class=HTMLResponse, include_in_schema=False)
async def root():
    """Serves a clean landing page for the SecureAuth Zero-Trust IAM API."""
    safe_project = html.escape(settings.PROJECT_NAME)
    safe_version = html.escape(settings.VERSION)
    docs_url = html.escape(f"{settings.API_V1_STR}/docs")
    redoc_url = html.escape(f"{settings.API_V1_STR}/redoc")
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>{safe_project}: Zero-Trust IAM &amp; Governance</title>
  <style>
    :root {{
      --bg: #09090b;
      --card: #111113;
      --tile: #09090b;
      --border: #27272a;
      --border-hover: #3f3f46;
      --text: #fafafa;
      --muted: #a1a1aa;
      --accent: #fafafa;
      --green: #10b981;
    }}
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
      background: var(--bg);
      color: var(--text);
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 2rem 1rem;
      line-height: 1.55;
      -webkit-font-smoothing: antialiased;
    }}
    .container {{
      max-width: 800px;
      width: 100%;
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 2.25rem;
    }}
    .badge {{
      display: inline-flex;
      align-items: center;
      gap: 0.45rem;
      font-size: 0.75rem;
      font-weight: 500;
      letter-spacing: 0.02em;
      color: var(--green);
      background: rgba(16, 185, 129, 0.08);
      border: 1px solid rgba(16, 185, 129, 0.25);
      padding: 0.25rem 0.7rem;
      border-radius: 999px;
      margin-bottom: 1rem;
    }}
    .dot {{
      width: 7px;
      height: 7px;
      border-radius: 50%;
      background: var(--green);
    }}
    h1 {{
      font-size: 1.75rem;
      font-weight: 700;
      letter-spacing: -0.025em;
      color: var(--text);
      margin-bottom: 0.5rem;
    }}
    .subtitle {{
      color: var(--muted);
      font-size: 0.95rem;
      margin-bottom: 1.6rem;
    }}
    .actions {{
      display: flex;
      flex-wrap: wrap;
      gap: 0.65rem;
      margin-bottom: 1.85rem;
    }}
    .btn {{
      display: inline-block;
      text-decoration: none;
      font-size: 0.875rem;
      font-weight: 500;
      padding: 0.6rem 1.1rem;
      border-radius: 6px;
      transition: background-color 0.15s ease, border-color 0.15s ease, opacity 0.15s ease;
    }}
    .btn-primary {{
      background: var(--accent);
      color: #09090b;
      font-weight: 600;
    }}
    .btn-primary:hover {{ opacity: 0.9; }}
    .btn-secondary {{
      background: transparent;
      color: var(--text);
      border: 1px solid var(--border);
    }}
    .btn-secondary:hover {{ border-color: var(--border-hover); background: rgba(255, 255, 255, 0.04); }}
    .grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 0.9rem;
      margin-bottom: 1.75rem;
    }}
    .tile {{
      background: var(--tile);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 1rem;
    }}
    .tile h3 {{
      font-size: 0.86rem;
      font-weight: 600;
      color: var(--text);
      margin-bottom: 0.35rem;
    }}
    .tile p {{
      font-size: 0.83rem;
      color: var(--muted);
    }}
    .footer {{
      border-top: 1px solid var(--border);
      padding-top: 1rem;
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      gap: 0.5rem;
      font-size: 0.82rem;
      color: var(--muted);
    }}
    .footer a {{ color: var(--text); text-decoration: none; }}
    .footer a:hover {{ text-decoration: underline; }}
  </style>
</head>
<body>
  <main class="container">
    <div class="badge"><span class="dot"></span> Operational &bull; v{safe_version}</div>
    <h1>{safe_project}</h1>
    <p class="subtitle">
      Zero-Trust Identity, Access Management &amp; Governance backend built with FastAPI, SQLAlchemy Async,
      and PyJWT, engineered for SOC 2, ISO/IEC 27001, and OWASP Top 10 audit readiness.
    </p>
    <div class="actions">
      <a class="btn btn-primary" href="{docs_url}">Open Interactive Swagger Docs</a>
      <a class="btn btn-secondary" href="{redoc_url}">ReDoc Reference</a>
      <a class="btn btn-secondary" href="/health">Health Status</a>
      <a class="btn btn-secondary" href="https://github.com/Drizzy-ul/secure-auth-api" target="_blank" rel="noopener">GitHub Repo</a>
    </div>
    <section class="grid">
      <div class="tile">
        <h3>Granular RBAC (OWASP A01)</h3>
        <p>Least-privilege declarative route guards with hierarchical role-escalation protection.</p>
      </div>
      <div class="tile">
        <h3>Token Lifecycle &amp; Replay Defense</h3>
        <p>Short-lived JWTs, SHA-256 hashed single-use refresh rotation, and automatic family revocation.</p>
      </div>
      <div class="tile">
        <h3>RFC 6238 TOTP MFA</h3>
        <p>Authenticator app enrollment, QR generation, and hashed single-use recovery backup codes.</p>
      </div>
      <div class="tile">
        <h3>SOC 2 / ISO 27001 Audit Trail</h3>
        <p>Immutable security event logging, hardened HTTP security headers, and sliding-window rate limits.</p>
      </div>
    </section>
    <footer class="footer">
      <span>Built by <strong>Kelvin Amartey Winston</strong>, Cyber &amp; AI Risk Analyst</span>
      <span>
        <a href="https://github.com/Drizzy-ul" target="_blank" rel="noopener">GitHub</a> &bull;
        <a href="https://linkedin.com/in/kelvin-winston" target="_blank" rel="noopener">LinkedIn</a>
      </span>
    </footer>
  </main>
</body>
</html>"""
