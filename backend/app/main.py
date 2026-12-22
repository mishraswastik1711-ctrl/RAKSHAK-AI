from contextlib import asynccontextmanager

from fastapi import FastAPI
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

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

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
