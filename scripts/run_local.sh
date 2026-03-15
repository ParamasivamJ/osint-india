#!/usr/bin/env bash
set -euo pipefail

export PYTHONUNBUFFERED=1
export ENV=${ENV:-dev}

echo "Starting Redis (docker)..."
docker run --rm -d --name redis-osint -p 6379:6379 redis:7-alpine

echo "Starting Celery workers..."
# worker & beat (optional). In Phase 1 we trigger scrapers as a foreground process.
celery -A orchestrator.worker.celery_app worker --loglevel=INFO -Q raw,enriched,alerts &

echo "Starting RSS scraper..."
python -m agents.scraper.news.rss_scraper &

echo "Starting Streamlit Dashboard..."
streamlit run services/dashboard/streamlit_app.py --server.port 8501
