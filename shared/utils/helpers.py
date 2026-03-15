from datetime import datetime, timezone
import hashlib

def now_utc():
    return datetime.now(timezone.utc)

def stable_id(text: str) -> str:
    return hashlib.sha1(text.encode("utf-8")).hexdigest()
