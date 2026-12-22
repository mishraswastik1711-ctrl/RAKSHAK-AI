
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware

from backend.app.api.routes import router
from backend.app.database import init_db


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    yield


app = FastAPI(
    title="RAKSHAK-AI",
    description="Unified AI-Powered Digital Safety & Cybersecurity Ecosystem",
    version="0.3.0",
    lifespan=lifespan,
)

# Restrict browser access to the local development frontend.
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
