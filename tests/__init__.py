"""Isolate tests from the operator's learned weights and site-trust files."""
import os
import tempfile

os.environ["SHEPARD_OSINT_NO_REGISTRY"] = "1"  # never pick up the operator's real API keys
os.environ["SHEPARD_OSINT_HOME"] = tempfile.mkdtemp(prefix="shepard-osint-test-home-")
for _k in ("BRAVE_API_KEY", "HIBP_API_KEY", "ANTHROPIC_API_KEY", "PDL_API_KEY", "TWILIO_ACCOUNT_SID", "TWILIO_AUTH_TOKEN", "SHEPARD_OSINT_MANIFEST_KEY"):
    os.environ.pop(_k, None)
