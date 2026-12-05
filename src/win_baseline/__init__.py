"""Offline Windows hardening comparator.

win-baseline reads exported configuration files (secedit INF, .reg, auditpol CSV,
GPO backup Registry.pol and GptTmpl.inf) and compares them with a baseline written
as data. It never reads the live registry and never changes a system.
"""

__version__ = "0.1.0"
