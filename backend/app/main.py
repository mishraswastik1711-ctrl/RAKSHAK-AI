from fastapi import FastAPI

from backend.app.api.routes import router

app = FastAPI(
    title="RAKSHAK-AI",
    description="Unified AI-Powered Digital Safety & Cybersecurity Ecosystem",
    version="0.3.0",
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
