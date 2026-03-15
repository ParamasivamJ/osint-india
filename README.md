# OSINT India System 🛡️

**OSINT India** is an AI-powered threat intelligence platform designed to monitor, filter, and visualize security threats in real-time. It leverages a multi-agent system built on a fast Redis messaging backbone and utilizes Cloud LLMs (Groq) for lightning-fast inference.

## 🚀 Quick Start (VM / Cloud Deployment)

### 1. Prerequisites
- **Docker & Docker Compose**
- **Python 3.10+**
- **Groq API Key** (Get from [console.groq.com](https://console.groq.com))

### 2. Installation
```bash
git clone <your-repo-url>
cd osint-india

# Start Databases (Redis, Qdrant, MongoDB)
docker-compose up -d

# Install Python Requirements
pip install -r requirements.txt
pip install plotly
```

### 3. Configuration
Copy the environment template and insert your keys:
```bash
cp .env.example .env
# Edit .env to add GROQ_API_KEY
```

### 4. Running the Pipeline
You can start the modular agents manually in separate terminal tmux sessions, or use the provided script.

**Manual Start:**
```bash
python agents/ingestion_worker.py    # RSS Scraper
python agents/processing_worker.py   # AI Analysis Pipeline
python agents/firebase_connector.py  # External UI Sync
streamlit run dashboard/streamlit_app.py  # Local Dashboard
```

**Automated Start (Windows PowerShell):**
```powershell
./scripts/start_all.ps1
```

## 📁 Architecture Overview
- **Data Ingestion**: Scraped data (RSS/Social) enters `stream:osint:raw` via Redis.
- **AI Processing Phase**: `processing_worker.py` routes data through a cascading analysis pipeline. 80% of benign documents exit early, while genuine threats are analyzed by a Llama3 70B model via Groq API.
- **Storage**: Real threats persist in MongoDB and Qdrant (for Vector RAG context).
- **Visualization**: Analysts use the Streamlit Dashboard (Port 8501) for geo-heatmapping and XAI explanations.

## 📚 Documentation
For deep-dives into workflows and editing RSS sources, see the explore the documentation directory.
