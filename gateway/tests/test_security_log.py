import json
import logging

from security_log import JsonFormatter


def test_evenement_au_format_json():
    record = logging.LogRecord("security", logging.WARNING, __file__, 1, "auth_failed", None, None)
    record.fields = {"src_ip": "203.0.113.7", "reason": "invalid_key"}

    ligne = JsonFormatter().format(record)
    data = json.loads(ligne)  # échoue si la ligne n'est pas du JSON valide

    assert data["event"] == "auth_failed"
    assert data["level"] == "WARNING"
    assert data["service"] == "llm-gateway"
    assert data["src_ip"] == "203.0.113.7"
    assert data["reason"] == "invalid_key"
    assert "timestamp" in data