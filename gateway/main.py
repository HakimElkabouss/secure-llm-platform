import hashlib
import hmac
import logging
import os
import threading
import time
import uuid
from collections import defaultdict, deque

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from pydantic import BaseModel, Field

from guardrails import detect_injection, redact
from security_log import log_event

# --- Configuration ---------------------------------------------------------
OLLAMA_URL = os.getenv("OLLAMA_URL", "http://localhost:11434")
MODEL = "qwen2.5:1.5b"  # M3 : le modèle est choisi par la gateway, jamais par l'utilisateur
# M2 : les clés autorisées viennent de l'environnement, jamais du code
API_KEYS = [k.strip() for k in os.getenv("API_KEYS", "").split(",") if k.strip()]
# M4 : limite de requêtes par minute et par clé
RATE_LIMIT_PER_MINUTE = int(os.getenv("RATE_LIMIT_PER_MINUTE", "10"))

app = FastAPI(title="Secure LLM Gateway")


# --- Format des messages ----------------------------------------------------
class ChatRequest(BaseModel):
    # M4 : une question ne peut être ni vide, ni trop longue
    question: str = Field(min_length=1, max_length=2000)


class ChatResponse(BaseModel):
    request_id: str  # M7 : permet de retrouver la requête dans les journaux
    answer: str
    # M5 : combien de données sensibles ont été masquées, et où
    redactions: dict[str, dict[str, int]]


# --- Sécurité ---------------------------------------------------------------
def verify_api_key(request: Request, authorization: str | None = Header(default=None)) -> str:
    """M2 : refuse toute requête sans clé valide.
    Renvoie l'empreinte de la clé (jamais la clé elle-même)."""
    token = (authorization or "").removeprefix("Bearer ").strip()
    if not token or not any(hmac.compare_digest(token, key) for key in API_KEYS):
        # M7 : on note l'échec, sans jamais écrire la clé essayée
        log_event(
            "auth_failed",
            logging.WARNING,
            src_ip=request.client.host if request.client else None,
            reason="missing_key" if not token else "invalid_key",
        )
        raise HTTPException(status_code=401, detail="invalid or missing API key")
    return hashlib.sha256(token.encode()).hexdigest()[:12]


# M4 : fenêtre glissante d'une minute, en mémoire
_history: dict[str, deque[float]] = defaultdict(deque)
_lock = threading.Lock()


def check_rate_limit(client_id: str) -> None:
    now = time.monotonic()
    with _lock:
        history = _history[client_id]
        while history and now - history[0] > 60:
            history.popleft()
        if len(history) >= RATE_LIMIT_PER_MINUTE:
            raise HTTPException(
                status_code=429,
                detail="rate limit exceeded",
                headers={"Retry-After": "60"},
            )
        history.append(now)


# --- Routes -----------------------------------------------------------------
@app.get("/healthz")
def healthz():
    return {"status": "ok"}


@app.post("/v1/chat", response_model=ChatResponse)
def chat(req: ChatRequest, request: Request, client_id: str = Depends(verify_api_key)):
    # M7 : le "contexte" commun à tous les événements de cette requête
    ctx = {
        "request_id": str(uuid.uuid4()),
        "client_id": client_id,
        "src_ip": request.client.host if request.client else None,
    }

    try:
        check_rate_limit(client_id)  # M4
    except HTTPException:
        log_event("rate_limited", logging.WARNING, **ctx)  # M7
        raise

    # M6 : on bloque les tentatives de manipulation du modèle
    rules = detect_injection(req.question)
    if rules:
        log_event("prompt_injection_blocked", logging.WARNING, rules=rules, **ctx)  # M7
        raise HTTPException(status_code=400, detail="request blocked by security policy")

    # M5 : on masque les secrets AVANT que la question n'atteigne le modèle
    question, found_in_question = redact(req.question)

    payload = {
        "model": MODEL,
        "messages": [{"role": "user", "content": question}],
        "stream": False,
    }
    start = time.perf_counter()
    try:
        r = httpx.post(f"{OLLAMA_URL}/api/chat", json=payload, timeout=120)
        r.raise_for_status()
    except httpx.HTTPError as exc:
        log_event("llm_backend_error", logging.ERROR, error=type(exc).__name__, **ctx)  # M7
        raise HTTPException(status_code=502, detail="LLM backend unavailable") from exc
    latency_ms = round((time.perf_counter() - start) * 1000)

    # M5 : on masque aussi la réponse (le modèle peut répéter ou inventer des données)
    answer, found_in_answer = redact(r.json()["message"]["content"])

    # M7 : une ligne par question réussie, sans jamais le texte de la question
    log_event(
        "chat_completed",
        model=MODEL,
        latency_ms=latency_ms,
        question_length=len(req.question),
        redactions_question=found_in_question,
        redactions_answer=found_in_answer,
        **ctx,
    )
    return ChatResponse(
        request_id=ctx["request_id"],
        answer=answer,
        redactions={"question": found_in_question, "answer": found_in_answer},
    )