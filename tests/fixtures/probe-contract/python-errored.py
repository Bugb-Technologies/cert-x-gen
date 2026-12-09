#!/usr/bin/env python3
# @id: python-errored
# @name: Python declared errored
# @author: CERT-X-GEN
# @severity: info
# @description: Declares an errored execution status without findings.
# @tags: cli, probe, diagnostic
# @target_kinds: cli
# @oracles: property
import json

print(json.dumps({
    "findings": [],
    "metadata": {"status": "errored", "detail": "python declared errored"},
}))
