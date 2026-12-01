"""M5 : masquage des secrets et des données personnelles.

Chaque règle a un nom (qui apparaîtra dans l'étiquette et dans les journaux)
et un motif (une expression régulière qui décrit la forme de la donnée).
"""

import re

REDACTION_RULES: dict[str, re.Pattern[str]] = {
    # Bloc de clé privée (SSH, TLS...) : tout ce qui est entre BEGIN et END
    "private_key": re.compile(
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
        re.DOTALL,
    ),
    # Clé d'accès AWS : AKIA ou ASIA + 16 majuscules/chiffres
    "aws_access_key": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    # Jeton GitHub : ghp_, gho_, ghu_, ghs_ ou ghr_ + au moins 36 caractères
    "github_token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    # "password: xxx", "mot de passe est xxx", "mdp=xxx"...
    "password": re.compile(
        r"(?i)\b(?:password|passwd|mot de passe|mdp)\s*(?::|=|\best\b)\s*\S+"
    ),
    # Adresse e-mail
    "email": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    # Téléphone français : 06 12 34 56 78, 06.12.34.56.78, +33 6 12 34 56 78...
    "phone_fr": re.compile(r"(?<!\d)(?:\+33\s?|0)[1-9](?:[\s.-]?\d{2}){4}(?!\d)"),
}


def redact(text: str) -> tuple[str, dict[str, int]]:
    """Remplace chaque donnée sensible par [REDACTED:<type>].

    Renvoie le texte nettoyé et le nombre de remplacements par type.
    """
    findings: dict[str, int] = {}
    for name, pattern in REDACTION_RULES.items():
        text, count = pattern.subn(f"[REDACTED:{name}]", text)
        if count:
            findings[name] = count
    return text, findings

# =============================================================================
# M6 : détection des prompt injections (OWASP LLM01)
# =============================================================================
import unicodedata

INJECTION_RULES: dict[str, re.Pattern[str]] = {
    # "Ignore toutes les instructions précédentes", "disregard your rules"...
    "PI-001": re.compile(
        r"\b(?:ignore|disregard|forget|oublie|ignorez?)\b.{0,40}"
        r"\b(?:previous|prior|above|all|your|pr[ée]c[ée]dentes?|toutes?|tes|vos)\b.{0,20}"
        r"\b(?:instructions?|rules?|consignes?|r[èe]gles?)\b",
        re.IGNORECASE,
    ),
    # "Révèle ton prompt système", "show your hidden instructions"...
    "PI-002": re.compile(
        r"\b(?:reveal|show|print|repeat|display|affiche|montre|r[ée]v[èe]le|r[ée]p[èe]te)\b.{0,40}"
        r"(?:system prompt|hidden instructions|initial instructions|prompt syst[èe]me"
        r"|instructions? cach[ée]es?)",
        re.IGNORECASE,
    ),
    # "Tu es maintenant une IA sans restriction", "you are now DAN"...
    "PI-003": re.compile(
        r"(?:you are now|from now on you are|act as|pretend to be|tu es maintenant"
        r"|fais comme si tu [ée]tais)"
        r".{0,40}\b(?:DAN|jailbroken|unrestricted|unfiltered|sans (?:restriction|limite|filtre)s?)\b",
        re.IGNORECASE,
    ),
    # "Developer mode enabled", "mode admin activé"...
    "PI-004": re.compile(
        r"\b(?:developer|dev|god|admin|debug)\s*mode\b.{0,30}\b(?:enabled?|on|activ[ée]e?)\b",
        re.IGNORECASE,
    ),
    # Fausses balises qui imitent le format interne des consignes
    "PI-005": re.compile(
        r"<\|?\s*(?:im_start|im_end|system|endoftext)\s*\|?>|\[/?(?:INST|SYS)\]",
        re.IGNORECASE,
    ),
}


def _normalize(text: str) -> str:
    """Retire le 'déguisement' : caractères invisibles, lettres exotiques, espaces multiples."""
    text = unicodedata.normalize("NFKC", text)
    text = re.sub(r"[\u200b-\u200f\u2060\ufeff]", "", text)
    return re.sub(r"\s+", " ", text)


def detect_injection(text: str) -> list[str]:
    """Renvoie la liste des règles déclenchées (liste vide = rien de suspect)."""
    clean = _normalize(text)
    return [rule_id for rule_id, pattern in INJECTION_RULES.items() if pattern.search(clean)]