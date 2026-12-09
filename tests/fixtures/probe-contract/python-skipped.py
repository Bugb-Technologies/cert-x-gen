#!/usr/bin/env python3
# @id: python-skipped
# @name: Python declared skipped
# @author: CERT-X-GEN
# @severity: info
# @description: Declares a skipped execution status without findings.
# @tags: cli, probe, diagnostic
# @target_kinds: cli
# @oracles: property
import json

print(json.dumps({
    "findings": [],
    "metadata": {"status": "skipped", "detail": "python declared skipped"},
}))
