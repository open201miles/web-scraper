# -*- coding: utf-8 -*-
# SPDX-License-Identifier: MIT
"""CWD-unabhängige Pytest-Konfiguration (verhindert fremde .pytest_temp-Verzeichnisse)."""
from __future__ import annotations

import pytest


def pytest_configure(config: pytest.Config) -> None:
    if config.option.basetemp is None:
        config.option.basetemp = str(config.rootpath / ".pytest_temp")
