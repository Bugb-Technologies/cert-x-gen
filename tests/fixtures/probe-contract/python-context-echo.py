#!/usr/bin/env python3
# @id: python-context-echo
# @name: Python context type contract
# @author: CERT-X-GEN
# @severity: info
# @description: Echoes the typed context values delivered by cxg.
# @tags: cli, probe, diagnostic
# @target_kinds: cli
# @oracles: property
import json
import os

context = json.loads(os.environ["CERT_X_GEN_CONTEXT"])
detail = json.dumps(context, sort_keys=True, separators=(",", ":"))
print(json.dumps({
    "findings": [],
    "metadata": {"status": "refuted", "detail": detail},
}))
