from fastapi import FastAPI
from .routers import scan  # Imports your scan.py file from the routers folder

app = FastAPI(
    title="Bug Bounty Automation API",
    version="1.0.0"
)

# Include your new subdomain & httpx enumeration router
app.include_router(scan.router, prefix="/api/v1", tags=["Recon Pipeline"])

@app.get("/")
def read_root():
    return {"status": "Automation backend is live"}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main.py:app", host="0.0.0.0", port=8000, reload=True)