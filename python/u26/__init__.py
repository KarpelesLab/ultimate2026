"""ultimate2026 (U26) — Python reference implementation of SPEC.md v0.2.

Reference quality: written to mirror the specification, not for speed, and NOT constant time.
"""

from .components import PROFILE_KEM_EPH, PROFILE_KEM_MAX, PROFILE_NIKE_MAX, PROFILE_SIG_MAX
from .keys import PrivateKey, PublicKey, fpr, generate

SPEC_VERSION = "0.2"

__all__ = ["PROFILE_KEM_EPH", "PROFILE_KEM_MAX", "PROFILE_NIKE_MAX", "PROFILE_SIG_MAX", "PrivateKey", "PublicKey",
           "fpr", "generate", "SPEC_VERSION"]
