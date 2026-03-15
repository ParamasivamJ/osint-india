# How to Get `firebase_credentials.json`

To enable the Real-Time Dashboard (Agent 3), you need a **Service Account Key** from Google Firebase.

### Step 1: Go to Firebase Console
1.  Open your browser and go to [https://console.firebase.google.com/](https://console.firebase.google.com/).
2.  Select your project (e.g., `osint-india`).

### Step 2: Open Project Settings
1.  Click the **Gear Icon** ⚙️ (next to "Project Overview" in the top left).
2.  Select **Project settings**.

### Step 3: Service Accounts
1.  Click on the **Service accounts** tab.
2.  You will see a code snippet (Node.js/Python). **Ignore the code.**
3.  Look for the button: **Generate new private key** (at the bottom).
4.  Click it. A warning popup will appear. Click **Generate Key**.

### Step 4: Save the File
1.  A file (e.g., `osint-india-firebase-adminsdk-xyz.json`) will download.
2.  **Rename** this file to `firebase_credentials.json`.
3.  **Move** this file into the `config/` folder of your project.
    *   Path: `c:\Users\Hp\Desktop\osint-india\config\firebase_credentials.json`

### Step 5: Verify
Once the file is there, restart the agent:
```bash
python agents/firebase_connector.py
```
It should say: `✅ Connected to Firebase Firestore.`
