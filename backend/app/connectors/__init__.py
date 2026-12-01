"""Imports every module in this package so each @register decorator fills the registry."""
import importlib
import logging
import pkgutil

for _m in pkgutil.iter_modules(__path__):
    try:
        importlib.import_module(f"{__name__}.{_m.name}")
    except Exception:  # one broken module must not take the whole registry down
        logging.getLogger(__name__).exception("failed to load %s", _m.name)
