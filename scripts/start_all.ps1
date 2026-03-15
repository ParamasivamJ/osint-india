# OSINT India - Production Startup Script
$ErrorActionPreference = "Stop"

Write-Host "Starting OSINT India System..." -ForegroundColor Green

# 1. Infrastructure
Write-Host ""
Write-Host "Checking Docker containers..." -ForegroundColor Cyan
try {
    $required = @("mongo-osint", "redis-osint", "qdrant-osint")
    $containers = docker ps --format "{{.Names}}" 2>$null
    foreach ($container in $required) {
        if ($containers -notcontains $container) {
            Write-Host "Missing container: $container. Starting..." -ForegroundColor Red
            docker-compose up -d
            Start-Sleep -Seconds 10
            break
        }
    }
} catch {
    Write-Host "Warning: Docker check failed. Continuing..." -ForegroundColor Yellow
}

Write-Host "Infrastructure ready." -ForegroundColor Green

# 2. Agents
Write-Host ""
Write-Host "Starting AI Agents..." -ForegroundColor Cyan

$agents = @(
    @{ Name = "Ingestion Worker"; Script = "agents/ingestion_worker.py" },
    @{ Name = "Social Ingestion"; Script = "agents/social_ingestion_worker.py" },
    @{ Name = "SpiderFoot Worker"; Script = "agents/spiderfoot_worker.py" },
    @{ Name = "Processing Worker"; Script = "agents/processing_worker.py" },
    @{ Name = "Firebase Connector"; Script = "agents/firebase_connector.py" }
)

foreach ($agent in $agents) {
    if (Test-Path $agent.Script) {
        Write-Host "  Starting $($agent.Name)..." -ForegroundColor Green
        $cmd = "cd '$PWD'; python $($agent.Script)"
        Start-Process powershell -ArgumentList "-NoExit", "-Command", "$cmd" -WindowStyle Normal
        Start-Sleep -Seconds 2
    } else {
        Write-Host "  Skipping $($agent.Name): $($agent.Script) not found" -ForegroundColor Yellow
    }
}

# 3. Dashboard
Write-Host ""
Write-Host "Starting Analyst Dashboard..." -ForegroundColor Cyan
if (Test-Path "dashboard/streamlit_app.py") {
    $dashCmd = "cd '$PWD'; streamlit run dashboard/streamlit_app.py"
    Start-Process powershell -ArgumentList "-NoExit", "-Command", "$dashCmd" -WindowStyle Normal
    Write-Host "  Dashboard started" -ForegroundColor Green
} else {
    Write-Host "  Dashboard script not found!" -ForegroundColor Red
}

Write-Host ""
Write-Host "OSINT India System Fully Operational!" -ForegroundColor Green
Write-Host ""
Write-Host "Access Points:" -ForegroundColor Yellow
Write-Host "  - Analyst Dashboard: http://localhost:8501" -ForegroundColor White
Write-Host "  - Unified Public Map: dashboard/osint_web_dashboard.html" -ForegroundColor White
Write-Host ""
Write-Host "Wait a few seconds for all windows to initialize..." -ForegroundColor Gray
