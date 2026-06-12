# 🚀 Fastapi Recon: AI-Powered Bug Bounty Automation Engine

StateSync Recon is a high-performance, asynchronous bug bounty reconnaissance framework built with FastAPI and orchestrated via n8n.

Unlike standard scanning tools that generate thousands of redundant alerts, StateSync tracks state over time using a relational SQLite database, handles strict data diffing to isolate only brand-new assets, and leverages Large Language Models (LLMs) to filter out noise, triage tech stacks, and prioritize high-value targets automatically.
## 🏗️ 5-Stage Modular Architecture

The framework operates across 5 isolated pipelines, splitting heavy binary tool executions (FastAPI) from logical data routing and AI reasoning engines (n8n):

1.    Subdomain Discovery & AI Scoring: Runs subfinder + assetfinder, resolves active targets via puredns, fingerprints web nodes using httpx, runs an automated database diff check, and ranks new assets (0-100) using structured AI analysis.

2.    High-Score Crawler: Isolates priority assets and launches katana to extract pure application maps, stripping out noisy third-party frameworks (Google Analytics, Cloudflare trackers, etc.).

3.    Deep JS Analysis & Diff Engine: Monitors first-party JavaScript bundles, detects content modifications using file hashing, and asks an AI agent to extract newly exposed API endpoints, routes, and hardcoded secrets.

4.    Automated Active Scanning: Launches targeted parameter reflection and vulnerability template checks (nuclei, dalfox) only against validated high-priority targets.

5.    Ad-Hoc Parameter Collector: An on-demand pipeline using gau/waybackurls + uro to construct clean, unique parameter wordlists for targeted dictionary fuzzing attacks.

## 📁 Repository Structure
- main.py - FastAPI Application Bootstrap
- config
    - database.py - SQLite Relational Database Tables Initialization
    - auth.py - API Key Authentication Middleware Layer
- resolvers.txt - Public/Private DNS Resolvers List (Required for Puredns)
- tmp_scans/ - Shared temporary recycling workspace folder
- .env - where env variables are stored (API_KEY)
- routers/
    - scan.py - Pipeline 1 API Endpoint Logic (Enum, Diff & Storage)
    - ...py

## 🛠️ Prerequisites & System Dependencies

Your underlying server environment must have the following security tools pre-installed and globally mapped in your system execution variables ($PATH):
```bash
    
    go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
    go install github.com/tomnomnom/assetfinder@latest
    go install github.com/d3mondev/puredns/v2@latest
    go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
```
## ⚙️ Backend Setup & Installation
Clone the Repository:
```bash
    git clone https://github.com/mhzabet/fastapi-recon.git
    cd fastapi-recon
```
Install Python Dependencies:
```bash
    pip install fastapi uvicorn requests
```
Provide Custom Resolvers:
Ensure you have a populated public/private DNS resolvers list named `resolvers.txt` dropped in the root folder. You can fetch a fresh list via massdns validation loops or open public providers.

Launch the API Microservice:
```bash
    uvicorn main.py:app --host 0.0.0.0 --port 8000
```
# 🧠 n8n Integration Guide
Pipeline 1 Data Flow Strategy

Connect an HTTP Request Node inside your n8n workflow workspace to point directly toward your FastAPI service deployments.
1. Start the Job (POST /api/v1/enum-subs)
```bash
    Headers: X-API-Key: your_secure_token
```
JSON Payload Matrix:

```JSON

{
  "program_name": "target_wildcard_program",
  "wildcards": ["target.com", "target.net"]
}
```
2. Poll Status Loop (GET /api/v1/result/enum-subs/{job_id})

Configure an n8n Wait Node set to 5–10 minutes to poll this endpoint. Once "status": "done" returns, process the structured metadata output block array containing only the freshly discovered subdomains:
```JSON

[
  {
    "subdomain": "dev-api.internal.target.com",
    "url": "https://dev-api.internal.target.com/login",
    "status_code": 403,
    "title": "Restricted Access",
    "tech": ["React", "Nginx", "Spring Boot"],
    "content_length": 4210
  }
]
```
3. AI Triage Scorer Configuration

Pass the enriched output object arrays into an Advanced LLM Node utilizing Structured JSON Output Mode with this system prompt structure:

You are an expert bug bounty reconnaissance assistant. Analyze the incoming subdomain strings and their HTTPX technology metadata profiles to return a strict JSON payload structured precisely under keys: "subdomain", "score" (0-100), and "reason". Rank targets running backend frameworks, hidden development structures, or 403/401 panels significantly higher than public-facing static layout servers.

# 🔒 Security & Safe Operational Best Practices

Keep API Tokens Hidden: Never hardcode your actual FastAPI key strings or Telegram bot credentials inside your code repositories. Use environment variables.

Storage Optimization: The API includes a dynamic finally block logic routine that cleans up heavy temporary terminal diagnostic logs inside tmp_scans/ on completion, protecting the server storage metrics.

Rate Limits: Keep concurrent worker thread profiles minimal by optimizing item list split delays inside n8n loops to protect your execution environments against CPU thrashing.

# 📝 License

Distributed under the MIT License. See LICENSE for more information.