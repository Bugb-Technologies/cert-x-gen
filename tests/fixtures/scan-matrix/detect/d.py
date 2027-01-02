#!/usr/bin/env python3
# @id: d-python
# @name: d python
# @severity: high
# @description: debug page
import json, os, urllib.request
u='http://%s:%s/debug'%(os.environ['CERT_X_GEN_TARGET_HOST'],os.environ['CERT_X_GEN_TARGET_PORT'])
try: b=urllib.request.urlopen(u).read().decode()
except urllib.error.HTTPError as e: b=e.read().decode()
print(json.dumps([{"title":"debug page","severity":"high","description":"marker","evidence":{}}] if 'CXG-MARKER' in b else []))
