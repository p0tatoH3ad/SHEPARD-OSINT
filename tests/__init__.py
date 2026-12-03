"""Isolate tests from the operator's learned weights and site-trust files."""
import os
import tempfile

os.environ["SHEPARD_OSINT_NO_REGISTRY"] = "1"  # never pick up the operator's real API keys
os.environ["SHEPARD_OSINT_HOME"] = tempfile.mkdtemp(prefix="shepard-osint-test-home-")
for _k in ("BRAVE_API_KEY", "HIBP_API_KEY", "ANTHROPIC_API_KEY", "PDL_API_KEY", "TWILIO_ACCOUNT_SID", "TWILIO_AUTH_TOKEN", "SHEPARD_OSINT_MANIFEST_KEY"):
    os.environ.pop(_k, None)
# The suite exercises analyst commands; when it runs inside an agent's shell, the agent tripwire
# (paths.in_agent_shell) would refuse them. Tests are not agents: clear the markers for this process only.
for _k in ("CLAUDECODE", "CLAUDE_CODE_SESSION_ID", "CLAUDE_CODE_ENTRYPOINT"):
    os.environ.pop(_k, None)
os.environ["SHEPARD_OSINT_ENGAGEMENTS"] = tempfile.mkdtemp(prefix="shepard-osint-test-engagements-")
