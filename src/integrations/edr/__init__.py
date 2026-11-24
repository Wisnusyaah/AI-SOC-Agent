"""EDR integrations for SamiGPT (CrowdStrike Falcon)."""

from .falcon.falcon_client import FalconEDRClient

__all__ = ["FalconEDRClient"]
