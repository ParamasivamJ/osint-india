# Set Groq API Key for OSINT India
# Run this before starting agents

Write-Host "🔑 Setting Groq API Key..." -ForegroundColor Cyan

# Prompt for API key
$apiKey = Read-Host "Enter your Groq API Key (starts with gsk_)"

if ($apiKey -match "^gsk_") {
    $env:GROQ_API_KEY = $apiKey
    Write-Host "✅ API Key set successfully!" -ForegroundColor Green
    Write-Host "Verification: $($env:GROQ_API_KEY.Substring(0,10))..." -ForegroundColor Gray
    Write-Host ""
    Write-Host "Now run: python agents/processing_worker.py" -ForegroundColor Yellow
} else {
    Write-Host "Invalid API key format. Should start with 'gsk_'" -ForegroundColor Red
}
