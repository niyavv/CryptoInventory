"""CryptoInventory: static discovery and inventory of cryptographic assets in Python code.

The package parses Python source files with :mod:`ast` (it never imports or executes
the scanned code), recognises cryptographic APIs, evaluates them with a configurable
rule-based risk engine and emits terminal, JSON (CBOM-inspired) and HTML reports.
"""

from __future__ import annotations

__version__ = "0.1.0"

__all__ = ["__version__"]
