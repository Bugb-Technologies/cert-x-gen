#!/bin/bash
# @id: d-shell
# @name: d shell
# @severity: high
b=$(curl -s "http://$CERT_X_GEN_TARGET_HOST:$CERT_X_GEN_TARGET_PORT/debug")
case "$b" in *CXG-MARKER*) echo '[{"title":"debug page","severity":"high","description":"marker"}]';; *) echo '[]';; esac
