"""The eight rules of spec §5, derived from the SN44 incident. One module per rule."""

from . import (
    credential_read,
    dynamic_exec,
    env_fingerprint,
    obfuscation,
    outbound_exfil,
    placeholder_model,
    readme_code_drift,
    weight_manipulation,
)

RULES = {
    r.RULE_ID: r.check
    for r in (env_fingerprint, credential_read, outbound_exfil, weight_manipulation,
              placeholder_model, readme_code_drift, dynamic_exec, obfuscation)
}

__all__ = ["RULES"]
