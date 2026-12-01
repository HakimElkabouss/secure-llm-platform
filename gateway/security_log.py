"""M7 : journaux de sécurité au format JSON, lisibles par un SIEM."""

import json
import logging
import sys
from datetime import UTC, datetime


class JsonFormatter(logging.Formatter):
    """Transforme chaque événement en une ligne JSON."""

    def format(self, record: logging.LogRecord) -> str:
        entry = {
            "timestamp": datetime.fromtimestamp(record.created, UTC).isoformat(),
            "level": record.levelname,
            "service": "llm-gateway",
            "event": record.getMessage(),
        }
        entry.update(getattr(record, "fields", {}))
        return json.dumps(entry, ensure_ascii=False)


logger = logging.getLogger("security")
_handler = logging.StreamHandler(sys.stdout)
_handler.setFormatter(JsonFormatter())
logger.addHandler(_handler)
logger.setLevel(logging.INFO)
logger.propagate = False


def log_event(event: str, level: int = logging.INFO, **fields) -> None:
    """Écrit un événement de sécurité. Ne JAMAIS y mettre une clé ou le texte d'une question."""
    logger.log(level, event, extra={"fields": fields})