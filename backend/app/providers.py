"""AI provider adapters + router. Ollama first, optional BYOK fallback, then deterministic Python.
Keys are encrypted at rest (Fernet), masked in all responses, and scrubbed from error messages."""
import os, stat, httpx
from pathlib import Path
from cryptography.fernet import Fernet, InvalidToken

class ProviderError(Exception): pass

def _fernet() -> Fernet:
    key = os.getenv("ENCRYPTION_KEY")
    if not key:   # dev only: persist a generated key outside git (see .gitignore)
        p = Path(".secrets/dev_fernet.key")
        if not p.exists():
            p.parent.mkdir(exist_ok=True); p.write_bytes(Fernet.generate_key()); p.chmod(stat.S_IRUSR | stat.S_IWUSR)
        key = p.read_text().strip()
    return Fernet(key.encode() if isinstance(key, str) else key)

def encrypt(secret: str) -> str: return _fernet().encrypt(secret.encode()).decode()
def decrypt(token: str) -> str:
    try: return _fernet().decrypt(token.encode()).decode()
    except InvalidToken: raise ProviderError("Stored key cannot be decrypted; check ENCRYPTION_KEY")
def mask(secret: str) -> str: return "••••" + secret[-4:] if len(secret) >= 8 else "••••"

def _scrub(msg: str, secret: str = "") -> str:
    return msg.replace(secret, "[redacted]") if secret else msg

class Ollama:
    name = "ollama"
    def __init__(self, url, model): self.url, self.model = url.rstrip("/"), model
    def test(self):
        try:
            r = httpx.get(f"{self.url}/api/tags", timeout=httpx.Timeout(3.0))
            r.raise_for_status()
        except httpx.ConnectError: raise ProviderError(f"Cannot reach Ollama at {self.url}. Start it with 'ollama serve'.")
        except httpx.TimeoutException: raise ProviderError("Ollama timed out while listing models")
        except httpx.HTTPError as e: raise ProviderError(f"Ollama returned an error: {type(e).__name__}")
        models = [m["name"] for m in r.json().get("models", [])]
        if self.model not in models: raise ProviderError(f"Model '{self.model}' is not installed. Installed: {', '.join(models) or 'none'}. Run 'ollama pull {self.model}'.")
        return f"Connected; model {self.model} is installed"
    def generate(self, prompt):
        try:
            r = httpx.post(f"{self.url}/api/generate", json=dict(model=self.model, prompt=prompt, stream=False),
                           timeout=httpx.Timeout(float(os.getenv("LLM_TIMEOUT", "60")), connect=2.0))
            r.raise_for_status(); return r.json()["response"]
        except (httpx.HTTPError, KeyError) as e: raise ProviderError(f"Ollama unavailable ({type(e).__name__})")

class OpenAICompat:
    name = "openai"
    def __init__(self, base, key, model): self.base, self.key, self.model = (base or "https://api.openai.com/v1").rstrip("/"), key, model
    def _call(self, prompt, max_tokens=400):
        try:
            r = httpx.post(f"{self.base}/chat/completions", headers={"Authorization": f"Bearer {self.key}"},
                           json=dict(model=self.model, max_tokens=max_tokens, messages=[{"role": "user", "content": prompt}]), timeout=30)
            if r.status_code in (401, 403): raise ProviderError("Provider rejected the API key")
            r.raise_for_status(); return r.json()["choices"][0]["message"]["content"]
        except ProviderError: raise
        except (httpx.HTTPError, KeyError, IndexError) as e: raise ProviderError(_scrub(f"Provider call failed ({type(e).__name__})", self.key))
    def test(self): self._call("Reply with OK", 5); return "Connected; key accepted"
    def generate(self, prompt): return self._call(prompt)

class Anthropic(OpenAICompat):
    name = "anthropic"
    def _call(self, prompt, max_tokens=400):
        try:
            r = httpx.post(f"{self.base or 'https://api.anthropic.com'}/v1/messages", headers={"x-api-key": self.key, "anthropic-version": "2023-06-01"},
                           json=dict(model=self.model, max_tokens=max_tokens, messages=[{"role": "user", "content": prompt}]), timeout=30)
            if r.status_code in (401, 403): raise ProviderError("Provider rejected the API key")
            r.raise_for_status(); return r.json()["content"][0]["text"]
        except ProviderError: raise
        except (httpx.HTTPError, KeyError, IndexError) as e: raise ProviderError(_scrub(f"Provider call failed ({type(e).__name__})", self.key))
    def __init__(self, base, key, model): self.base, self.key, self.model = base.rstrip("/") if base else "", key, model

class Gemini(OpenAICompat):
    name = "gemini"
    def _call(self, prompt, max_tokens=400):
        try:
            r = httpx.post(f"https://generativelanguage.googleapis.com/v1beta/models/{self.model}:generateContent", headers={"x-goog-api-key": self.key},
                           json=dict(contents=[{"parts": [{"text": prompt}]}]), timeout=30)
            if r.status_code in (400, 401, 403): raise ProviderError("Provider rejected the API key or request")
            r.raise_for_status(); return r.json()["candidates"][0]["content"]["parts"][0]["text"]
        except ProviderError: raise
        except (httpx.HTTPError, KeyError, IndexError) as e: raise ProviderError(_scrub(f"Provider call failed ({type(e).__name__})", self.key))
    def __init__(self, base, key, model): self.key, self.model = key, model

ADAPTERS = {"openai": OpenAICompat, "anthropic": Anthropic, "gemini": Gemini}
SUPPORTED = [dict(id="ollama", label="Local Ollama", needs_key=False, paid=False),
             dict(id="openai", label="OpenAI-compatible API", needs_key=True, paid=True),
             dict(id="anthropic", label="Anthropic API", needs_key=True, paid=True),
             dict(id="gemini", label="Google Gemini API", needs_key=True, paid=True)]

def build(cfg, cred):
    """Return (name, adapter) for the configured fallback, or None."""
    if not (cfg.fallback_enabled and cfg.fallback in ADAPTERS and cred): return None
    key = decrypt(cred.enc_key)
    return cfg.fallback, ADAPTERS[cfg.fallback](cfg.fb_base_url, key, cfg.fb_model), key

def generate(cfg, cred, prompt: str) -> dict:
    """Primary -> BYOK fallback (only if enabled + configured) -> None (caller uses deterministic output)."""
    failures = []
    if cfg.primary == "ollama":
        try: return dict(text=Ollama(cfg.ollama_url, cfg.ollama_model).generate(prompt), provider="ollama", failures=failures)
        except ProviderError as e: failures.append(dict(provider="ollama", error=str(e)))
    fb = build(cfg, cred)
    if fb:
        try: return dict(text=fb[1].generate(prompt), provider=fb[0], failures=failures)
        except ProviderError as e: failures.append(dict(provider=fb[0], error=_scrub(str(e), fb[2])))
    return dict(text=None, provider="deterministic", failures=failures)
