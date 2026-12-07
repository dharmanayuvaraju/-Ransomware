"""Structured logging configuration for the Sentinel Cloud Server."""

import logging
import sys


def configure_logging(level: str = "INFO") -> None:
    """Configure root logging format and level cleanly."""
    numeric = getattr(logging, level.upper(), logging.INFO)
    logging.basicConfig(
        level=numeric,
        format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        stream=sys.stdout,
        force=True,
    )
    logging.getLogger("uvicorn.access").setLevel(logging.WARNING)
