# Groq API Setup Guide

## Step 1: Get Your Free Groq API Key

1. Visit **https://console.groq.com**
2. Click **"Sign Up"** (use Google/GitHub for quick signup)
3. Once logged in, go to **"API Keys"** in the left sidebar
4. Click **"Create API Key"**
5. Copy the key (starts with `gsk_...`)

---

## Step 2: Set Environment Variable (Windows)

### Option A: PowerShell (Temporary - Current Session Only)
```powershell
$env:GROQ_API_KEY = "gsk_your_key_here"
```

### Option B: System Environment Variable (Permanent)
1. Press `Win + R`, type `sysdm.cpl`, press Enter
2. Go to **"Advanced"** tab → **"Environment Variables"**
3. Under **"User variables"**, click **"New"**
4. Variable name: `GROQ_API_KEY`
5. Variable value: `gsk_your_key_here`
6. Click **OK** on all dialogs
7. **Restart your terminal**

---

## Step 3: Verify Setup

Run this in PowerShell:
```powershell
python -c "import os; print('✅ API Key found' if os.getenv('GROQ_API_KEY') else '❌ API Key not set')"
```

---

## Step 4: Restart Processing Worker

Once the API key is set:
1. Stop the current `processing_worker.py` (Ctrl+C)
2. Run: `python agents/processing_worker.py`
3. Look for: `✅ LLM Service enabled`

---

## Rate Limits (Free Tier)
- **30 requests/minute**
- **Unlimited daily requests**
- **Model:** Llama 3 70B (8192 token context)

This is more than enough for your OSINT system!
