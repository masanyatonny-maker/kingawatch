import json
import os
from pathlib import Path
import requests


def _load_dotenv(env_path: str = ".env") -> None:
    path = Path(env_path)
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


_load_dotenv()

DEFAULT_BASE_URL = (
    os.getenv("OLLAMA_BASE_URL")
    or os.getenv("OLLAMA_HOST")
    or "http://192.168.5.102:11434"
).rstrip("/")
DEFAULT_MODEL = os.getenv("OLLAMA_MODEL", "llama3.2:3b")


def analyze_alert(
    alert: dict,
    model: str = DEFAULT_MODEL,
    base_url: str = DEFAULT_BASE_URL,
    timeout: int = 60,
) -> dict:
    prompt = (
        "You are a SOC triage assistant. Analyze this security alert and return concise JSON "
        "with keys: severity, summary, likely_cause, recommended_actions (list).\n\n"
        f"Alert:\n{json.dumps(alert, indent=2)}"
    )

    try:
        resp = requests.post(
            f"{base_url}/api/generate",
            json={
                "model": model,
                "prompt": prompt,
                "stream": False,
                "format": "json",
            },
            timeout=timeout,
        )
        resp.raise_for_status()
    except requests.RequestException as exc:
        return {"error": f"Ollama request failed: {exc}", "base_url": base_url, "model": model}

    raw = resp.json().get("response", "")
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return {"raw_response": raw}
