from langdetect import detect
from shared.utils.logger import get_logger
log = get_logger("langdet")

def detect_lang(text: str) -> str:
    try:
        return detect(text)
    except Exception:
        return "und"
