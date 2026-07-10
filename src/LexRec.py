# short_json_logger.py
import logging
import json
from datetime import datetime, timezone

class LexTrc:
    """Compact JSON logger with 3-letter keys and UTC timestamps."""

    class ShortJSONFormatter(logging.Formatter):
        """Formatter that outputs logs in compact JSON with 3-letter keys."""
        def format(self, record):
            log_entry = {
                "tme": datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(),
                "lvl": record.levelname[:3],
                "cmp": record.name,
                "msg": record.getMessage(),
            }
            return json.dumps(log_entry)

    def __init__(self, name="wrice", level=logging.DEBUG, stream_handler=True):
        self.logger = logging.getLogger(name)
        if not self.logger.handlers:
            self.logger.setLevel(level)
            if stream_handler:
                handler = logging.StreamHandler()
                handler.setFormatter(self.ShortJSONFormatter())
                self.logger.addHandler(handler)

    def get_logger(self):
        """Return the configured logger instance."""
        return self.logger
