
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded

from backend.app.api.routes import router
from backend.app.api.auth_routes import validate_auth_configuration
from backend.app.database import init_db
from backend.app.rate_limit import limiter


@asynccontextmanager
async def lifespan(app: FastAPI):
    validate_auth_configuration()
    await init_db()
    yield


app = FastAPI(
    title="RAKSHAK-AI",
    description="Unified AI-Powered Digital Safety & Cybersecurity Ecosystem",
    version="0.3.0",
    lifespan=lifespan,
)

app.state.limiter = limiter
app.add_exception_handler(
    RateLimitExceeded,
    _rate_limit_exceeded_handler,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=False,
    allow_methods=[
        "GET",
        "POST",
        "DELETE",
        "OPTIONS",
    ],
    allow_headers=[
        "Content-Type",
        "Authorization",
    ],
)


@app.middleware("http")
async def add_security_headers(
    request: Request,
    call_next,
):
    response = await call_next(request)

    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = (
        "camera=(), microphone=(), geolocation=()"
    )
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"

    return response


app.include_router(router)


@app.get("/")
async def home():
    return {
        "project": "RAKSHAK-AI",
        "status": "online",
        "message": "Your digital safety companion is starting up.",
    }


@app.get("/health")
async def health_check():
    return {
        "status": "healthy",
        "service": "RAKSHAK-AI Backend",
    }
