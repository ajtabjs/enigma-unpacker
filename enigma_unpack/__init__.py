"""Enigma Protector unpacking toolkit.

The package is deliberately split so the core works without GTK:

* :mod:`enigma_unpack.pe`            - PE parsing and file reconstruction
* :mod:`enigma_unpack.memory`        - memory maps, PE scanning, scoring
* :mod:`enigma_unpack.enigma`        - static/runtime Enigma indicators
* :mod:`enigma_unpack.process_linux` - /proc backend and Wine launching
* :mod:`enigma_unpack.process_windows` - Win32 backend
* :mod:`enigma_unpack.dumper`        - dump orchestration and reports
* :mod:`enigma_unpack.cli`           - command line interface
* :mod:`enigma_unpack.gui`           - optional GTK3 interface
"""

__version__ = "0.1.0"

__all__ = ["__version__"]
