#!/usr/bin/env node
// @id: d-javascript
// @name: d javascript
// @severity: high
fetch(`http://${process.env.CERT_X_GEN_TARGET_HOST}:${process.env.CERT_X_GEN_TARGET_PORT}/debug`).then(r=>r.text()).then(b=>console.log(JSON.stringify(b.includes('CXG-MARKER')?[{title:'debug page',severity:'high',description:'marker'}]:[])));
