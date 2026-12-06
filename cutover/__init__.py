"""CUTOVER - find what breaks when browsers stop trusting P-256 certificate authorities,
and how ready your TLS is for post-quantum key exchange."""
from datetime import datetime, timezone

__version__ = "0.1.0"

# Chrome (164+) and Edge stop trusting chains that rely on an ECDSA P-256 CA key at this instant.
DEADLINE = datetime(2027, 3, 15, 0, 0, 0, tzinfo=timezone.utc)
# A 90-day certificate issued on/after this date from a P-256 CA is still valid on DEADLINE.
RENEWAL_CUTOFF = datetime(2026, 12, 15, 0, 0, 0, tzinfo=timezone.utc)
