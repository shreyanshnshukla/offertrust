"""
OfferTrust - Main FastAPI application entry point.
Recruitment offer verification portal.
"""

import os
from fastapi import FastAPI, Request
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from starlette.middleware.base import BaseHTTPMiddleware

from app.models.database import init_db
from app.routes import auth, candidate, hr, admin, public

# Initialize database on startup
init_db()

app = FastAPI(
    title="OfferTrust",
    description="Recruitment Offer Verification Portal",
    version="1.0.0",
    docs_url=None,  # Disable in production
    redoc_url=None,
)

# Security headers middleware
class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Add security headers to every response."""

    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "script-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; "
            "font-src 'self'; "
            "frame-ancestors 'none';"
        )
        return response


app.add_middleware(SecurityHeadersMiddleware)

# Mount static files
app.mount("/static", StaticFiles(directory="app/static"), name="static")

# Include routers
app.include_router(auth.router)
app.include_router(candidate.router)
app.include_router(hr.router)
app.include_router(admin.router)
app.include_router(public.router)

templates = Jinja2Templates(directory="app/templates")


@app.get("/", response_class=HTMLResponse)
async def home(request: Request):
    """Landing page."""
    from app.dependencies import get_current_user
    user = get_current_user(request)
    if user:
        return RedirectResponse("/dashboard", status_code=302)
    return RedirectResponse("/auth/login", status_code=302)


@app.exception_handler(403)
async def forbidden_handler(request: Request, exc):
    from app.dependencies import get_current_user, get_template_context
    user = get_current_user(request)
    ctx = get_template_context(request, user=user, detail=str(exc.detail))
    return templates.TemplateResponse("errors/403.html", ctx, status_code=403)


@app.exception_handler(404)
async def not_found_handler(request: Request, exc):
    from app.dependencies import get_current_user, get_template_context
    user = get_current_user(request)
    ctx = get_template_context(request, user=user)
    return templates.TemplateResponse("errors/404.html", ctx, status_code=404)
