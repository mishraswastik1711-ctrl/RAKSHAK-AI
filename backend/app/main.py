
from fastapi import FastAPI

app = FastAPI(
    title="RAKSHAK-AI",
    description="Unified AI-Powered Digital Safety & Cybersecurity Ecosystem",
    version="0.1.0",
)


@app.get("/")
async def home():
    return {
        "project": "RAKSHAK-AI",
        "status": "online",
        "message": "Your digital safety companion is starting up."
    }


@app.get("/health")
async def health_check():
    return {
        "status": "healthy",
        "service": "RAKSHAK-AI Backend"
    }
