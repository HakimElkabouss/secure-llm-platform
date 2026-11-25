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