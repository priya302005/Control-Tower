"""
llm.py - talks to an AI model through the OpenAI-style chat API.
Standard library only. Settings come from environment variables, never from code.

  LLM_API_KEY   your key (default provider: Groq)
  LLM_URL       optional, e.g. http://localhost:11434/v1 for a local Ollama model
  LLM_MODEL     optional model name

The server also reads these from a file named .env next to this file (never committed).
"""
import json
import os
import time
import urllib.error
import urllib.request

DEFAULT_URL = "https://api.groq.com/openai/v1"
DEFAULT_MODEL = "openai/gpt-oss-20b"
RETRY_STATUS = {429, 500, 502, 503, 504}      # busy or temporary problems: try again
ATTEMPTS = 3


def load_env():
    """Read KEY=value lines from .env without overriding variables that are already set."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    key, value = line.split("=", 1)
                    os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))
    except OSError:
        pass


def settings():
    return (os.environ.get("LLM_URL", DEFAULT_URL).rstrip("/"),
            os.environ.get("LLM_MODEL", DEFAULT_MODEL),
            os.environ.get("LLM_API_KEY", ""))


def info():
    url, model, key = settings()
    return {"configured": bool(key or os.environ.get("LLM_URL")), "model": model, "url": url}


def chat(messages, tools):
    """Returns the model's reply message: {"content": ..., "tool_calls": [...]}"""
    url, model, key = settings()
    headers = {"Content-Type": "application/json", "User-Agent": "control-tower"}
    if key:
        headers["Authorization"] = "Bearer " + key
    body = json.dumps({"model": model, "messages": messages, "tools": tools}).encode()
    pause = float(os.environ.get("LLM_RETRY_WAIT", "2"))
    problem = ""
    for attempt in range(ATTEMPTS):
        try:
            request = urllib.request.Request(url + "/chat/completions", body, headers)
            with urllib.request.urlopen(request, timeout=60) as response:
                return json.load(response)["choices"][0]["message"]
        except urllib.error.HTTPError as e:
            problem = f"AI service said {e.code}: {e.read().decode(errors='replace')[:300]}"
            if e.code not in RETRY_STATUS:
                raise RuntimeError(problem)
            try:
                wait = min(float(e.headers.get("Retry-After", "")), 20)
            except ValueError:
                wait = pause * (attempt + 1)
        except (OSError, KeyError, IndexError, ValueError) as e:
            raise RuntimeError(f"Could not get an answer from the AI service: {e}")
        if attempt < ATTEMPTS - 1:
            time.sleep(wait)
    raise RuntimeError(problem + f" (tried {ATTEMPTS} times)")