from fastapi import Header, HTTPException
from .config import API_KEY

def verify_api_key(x_api_key: str = Header(None)):
    if x_api_key is None:
        raise HTTPException(status_code=401, detail="Missing API Key")

    if x_api_key != API_KEY:
        raise HTTPException(status_code=403, detail="Invalid API Key")