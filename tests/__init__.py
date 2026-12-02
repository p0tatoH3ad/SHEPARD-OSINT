"""Isolate tests from the operator's learned weights and site-trust files."""
import os
import tempfile

os.environ["OSINT_HARNESS_HOME"] = tempfile.mkdtemp(prefix="osint-harness-test-home-")
for _k in ("BRAVE_API_KEY", "PDL_API_KEY", "TWILIO_ACCOUNT_SID", "TWILIO_AUTH_TOKEN", "OSINT_HARNESS_MANIFEST_KEY"):
    os.environ.pop(_k, None)
