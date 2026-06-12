import os
import json
import uuid
import shutil
import threading
import subprocess
import sqlite3
from fastapi import APIRouter, Depends, HTTPException
from ..config.auth import verify_api_key
from ..config.database import get_db_connection

router = APIRouter()

ROUTERS_DIR = os.path.dirname(os.path.abspath(__file__))
BASE_DIR = os.path.dirname(ROUTERS_DIR)

TEMP_DIR = os.path.join(BASE_DIR, "tmp_scans")
RESOLVER_PATH = os.path.join(BASE_DIR, "resolvers.txt")
os.makedirs(TEMP_DIR, exist_ok=True)

# In-Memory status map for n8n polling loops
JOBS = {}

def run_subdomain_pipeline(job_id: str, program_name: str, wildcards: list):
    job_dir = os.path.join(TEMP_DIR, job_id)
    
    try:
        JOBS[job_id]["status"] = "running"
        os.makedirs(job_dir, exist_ok=True)
        
        wildcards_file = os.path.join(job_dir, "wildcards.txt")
        raw_subs_file = os.path.join(job_dir, "raw_subs.txt")
        resolved_subs_file = os.path.join(job_dir, "resolved_subs.txt")
        httpx_res_file = os.path.join(job_dir, "httpx_live.json")

        with open(wildcards_file, "w") as f:
            f.write("\n".join(wildcards))

        # 1. Run Subfinder (Passive Discovery)
        subprocess.run(["subfinder", "-dL", wildcards_file, "-silent"], stdout=open(raw_subs_file, "w"), check=True)

        # 2. Run Assetfinder (Scraping) and append to raw file
        with open(raw_subs_file, "a") as out:
            for domain in wildcards:
                domain = domain.strip()
                if domain:
                    r = subprocess.run(["assetfinder", "--subs-only", domain], capture_output=True, text=True, check=True)
                    out.write(r.stdout)

        # 3. Clean duplicates and verify alive targets via Puredns
        subprocess.run(["puredns", "resolve", raw_subs_file, "--resolvers", RESOLVER_PATH, "--write", resolved_subs_file], check=True)

        current_resolved_subs = set()
        if os.path.exists(resolved_subs_file):
            with open(resolved_subs_file, "r") as f:
                current_resolved_subs = {line.strip() for line in f if line.strip()}

        # 4. Fingerprint web services and open ports via HTTPX
        subprocess.run([
            "/opt/homebrew/bin/httpx", "-l", resolved_subs_file, "-silent", "-status-code", 
            "-title", "-tech-detect", "-follow-redirects", "-json", "-o", httpx_res_file
        ], check=True)

        httpx_data = {}
        if os.path.exists(httpx_res_file):
            with open(httpx_res_file, "r") as f:
                for line in f:
                    if line.strip():
                        item = json.loads(line)
                        input_host = item.get("input") or item.get("url")
                        if input_host:
                            tech_list = item.get("tech-detect", [])
                            tech_str = ",".join(tech_list) if tech_list else ""
                            
                            httpx_data[input_host] = {
                                "url": item.get("url"),
                                "status_code": item.get("status_code"),
                                "title": item.get("title", ""),
                                "tech": tech_str,
                                "content_length": item.get("content_length", 0)
                            }

        # 5. Database Diff Engine: Save to DB and extract ONLY brand new assets
        new_subdomains_meta = []
        conn = get_db_connection()
        cursor = conn.cursor()

        for sub in current_resolved_subs:
            meta = httpx_data.get(sub, {
                "url": f"http://{sub}", "status_code": None, "title": "No Web Service", "tech": "", "content_length": 0
            })
            
            try:
                # SQLite UNIQUE constraint ensures duplicates are ignored
                cursor.execute('''
                    INSERT INTO subdomains (program_name, subdomain, url, status_code, title, tech, content_length)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                ''', (program_name, sub, meta["url"], meta["status_code"], meta["title"], meta["tech"], meta["content_length"]))
                
                # If rowcount == 1, it means this record is brand-new to the database
                if cursor.rowcount == 1:
                    meta["subdomain"] = sub
                    # Format tech back to a native array string for n8n's parser
                    meta["tech"] = meta["tech"].split(",") if meta["tech"] else []
                    new_subdomains_meta.append(meta)
                    
            except sqlite3.IntegrityError:
                continue

        conn.commit()
        conn.close()

        # Update global memory job map
        JOBS[job_id]["status"] = "done"
        JOBS[job_id]["new_subdomains"] = new_subdomains_meta
        JOBS[job_id]["total_found"] = len(current_resolved_subs)

    except Exception as e:
        JOBS[job_id]["status"] = "error"
        JOBS[job_id]["error"] = str(e)
        
    finally:
        # Wipe out raw files from the server's drive to protect disk storage
        if os.path.exists(job_dir):
            shutil.rmtree(job_dir)


@router.post("/enum-subs")
def start_subdomain_enum(data: dict, auth=Depends(verify_api_key)):
    if "program_name" not in data or "wildcards" not in data:
        raise HTTPException(status_code=400, detail="Missing program_name or wildcards array")

    job_id = str(uuid.uuid4())
    JOBS[job_id] = {"status": "queued", "new_subdomains": [], "total_found": 0, "error": None}

    thread = threading.Thread(target=run_subdomain_pipeline, args=(job_id, data["program_name"], data["wildcards"]))
    thread.start()

    return {"job_id": job_id, "status": "started"}


@router.get("/result/enum-subs/{job_id}")
def get_enum_results(job_id: str):
    job = JOBS.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job execution record missing")
    return job
