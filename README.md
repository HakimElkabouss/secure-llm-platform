# Secure LLM Platform
![CI](https://github.com/HakimElkabouss/secure-llm-platform/actions/workflows/ci.yml/badge.svg)

A self-hosted Large Language Model (LLM), protected by a security gateway.
Built step by step to practice **DevSecOps**, **AI security** and **Kubernetes**.

## Why this project?

Tools like [Ollama](https://ollama.com) make it easy to run an LLM on your own machine.
But Ollama has **no authentication**: anyone who can reach it can use your GPU,
delete models, or install a modified one.

This project puts a **gateway** in front of the model. Every request must go
through it, and the gateway applies security controls before anything reaches the LLM.

```
Client ──(API key)──▶ Gateway ──▶ Ollama (LLM on GPU)
                         │
                         └──▶ Security logs (SIEM)
```

The risks and the controls are described in the [threat model](docs/threat-model.md).

## Roadmap

- [x] Run an LLM locally on GPU (Ollama + NVIDIA Container Toolkit)
- [x] Threat model (risks R1–R9, controls M1–M7)
- [x] Gateway with a single allowed route (M3)
- [x] API key authentication, fail-closed (M2)
- [x] Rate limiting and prompt size limit (M4)
- [x] Secret and personal data redaction (M5)
- [x] Prompt injection detection (M6)
- [x] Unit tests for guardrails (pytest)
- [x] Security logs in JSON for a SIEM (M7)
- [x] Unit tests
- [x] Docker image and Docker Compose
- [x] Network isolation with Docker: Ollama has no exposed port and no Internet access (M1)
- [x] CI/CD pipeline with security scans (GitHub Actions)
- [ ] Kubernetes deployment with network isolation (M1)
- [ ] Monitoring (Prometheus, Grafana) and detection rules

## Quick start

Requirements: Docker with Docker Compose, an NVIDIA GPU with the NVIDIA Container Toolkit
(optional: remove the `deploy` block in `docker-compose.yml` to run on CPU).

```bash
# 1. Download the model once (Ollama has no Internet access at runtime)
docker volume create ollama-data
docker run --rm -v ollama-data:/root/.ollama --entrypoint ollama ollama/ollama:0.40.16 \
  sh -c "ollama serve & sleep 5 && ollama pull qwen2.5:1.5b"

# 2. Create an API key (never committed)
echo "API_KEYS=$(openssl rand -hex 32)" > gateway/.env

# 3. Start everything
docker compose up -d --build

# 4. Ask a question
KEY=$(grep API_KEYS gateway/.env | cut -d= -f2)
curl http://localhost:8080/v1/chat \
  -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -d '{"question": "What is Kubernetes?"}'
```

## Run the tests

```bash
cd gateway
pip install -r requirements-dev.txt
python -m pytest -v
```

## Author

Hakim El Kabouss