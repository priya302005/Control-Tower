"""
llm.py - talks to an AI model through the OpenAI-style chat API.
Standard library only. Settings come from environment variables, never from code.

  LLM_API_KEY   your key (default provider: Groq)
  LLM_URL       optional, e.g. http://localhost:11434/v1 for a local Ollama model
  LLM_MODEL     optional model name
"""
import json
import os
import urllib.error
import urllib.request

DEFAULT_URL = "https://api.groq.com/openai/v1"
DEFAULT_MODEL = "openai/gpt-oss-20b"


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
    try:
        request = urllib.request.Request(url + "/chat/completions", body, headers)
        with urllib.request.urlopen(request, timeout=60) as response:
            return json.load(response)["choices"][0]["message"]
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"AI service said {e.code}: {e.read().decode(errors='replace')[:300]}")
    except (OSError, KeyError, IndexError, ValueError) as e:
        raise RuntimeError(f"Could not get an answer from the AI service: {e}")
