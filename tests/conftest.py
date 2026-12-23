"""Outils partagés par les tests."""

from pathlib import Path

import pytest

from cryptoagile.config import charger_config

DOSSIER_EXEMPLES = Path(__file__).parent / "exemples"


@pytest.fixture
def config():
    """Configuration par défaut, neuve pour chaque test."""
    return charger_config()
