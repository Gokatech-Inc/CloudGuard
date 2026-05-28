from fastapi import FastAPI
from contextlib import asynccontextmanager
from app.database import init_db
from app.routers import auth, scans, remediation


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    yield


app = FastAPI(
    title="CloudGuard",
    description="Cloud Security Posture & Compliance Automation Platform",
    version="1.0.0",
    lifespan=lifespan,
)

app.include_router(auth.router)
app.include_router(scans.router)
app.include_router(remediation.router)


@app.get("/health")
async def health():
    return {"status": "healthy", "service": "CloudGuard"}
