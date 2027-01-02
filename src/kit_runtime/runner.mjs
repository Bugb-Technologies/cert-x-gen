// cxg native kit runner. Node evaluates one kit's cxgProbe(cxg); every effect is an RPC to cxg.
// Protocol: one JSON object per line. Requests go to stdout, replies come back on stdin.
//   -> {"rpc": n, "op": "fetch", "idx": i|null, "method", "path", "body", "headers"}
//   -> {"rpc": n, "op": "raw", ... the fetch fields, "max_redirects", "multipart"}
//   -> {"rpc": n, "op": "race", "idx": i|null, "args": {requests, readback, invariant}}
//   -> {"rpc": n, "op": "oast_poll", "label", "timeout_ms"}
//   -> {"rpc": n, "op": "oast_redirect", "label", "location", "status"}
//   -> {"rpc": n, "op": "ws", "idx": i|null, "args": {url, messages, protocols, script, timeoutMs}}
//   -> {"rpc": n, "op": "sealed_claim", "label", "value"}
//   -> {"rpc": n, "op": "marker_mint", "label"}
//   -> {"rpc": n, "op": "oast_reply", "label", "spec": {status, headers, body}}
//   -> {"rpc": n, "op": "cli_run", "args": {args, stdin, stdinFile, env, timeoutMs}}
//   -> {"rpc": n, "op": "file_read", "path"}
//   <- {"rpc": n, "result": {...}}
//   -> {"done": true, "findings": [...]}  or  {"done": true, "error": "...", "argument_error": bool}
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createInterface } from 'node:readline';
import vm from 'node:vm';

const init = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const out = (obj) => process.stdout.write(JSON.stringify(obj) + '\n');
const pending = new Map();
let next = 1;
createInterface({ input: process.stdin }).on('line', (line) => {
  let msg; try { msg = JSON.parse(line); } catch { return; }
  const waiter = pending.get(msg.rpc);
  if (!waiter) return;
  pending.delete(msg.rpc);
  if (msg.error) waiter.reject(Object.assign(new Error(msg.error), { name: msg.name || 'Error' }));
  else waiter.resolve(msg.result);
});
const call = (op, args) => new Promise((resolve, reject) => {
  const rpc = next++;
  pending.set(rpc, { resolve, reject });
  out({ rpc, op, ...args });
});

function requireHttpArguments(primitive, path, opts, idx, argc) {
  const asCall = primitive.endsWith('As');
  const signature = primitive + (asCall ? '(idx, path, opts)' : '(path, opts)');
  const fail = (reason) => {
    const error = new TypeError(signature + ': ' + reason);
    error.name = 'CxgPrimitiveArgumentError';
    throw error;
  };
  if (argc > (asCall ? 3 : 2)) fail('too many arguments');
  if (typeof path !== 'string') fail('path must be a string; pass {method, body, headers} as options');
  if (asCall && (!Number.isInteger(idx) || idx < 0)) fail('idx must be a non-negative integer');
  if (opts !== undefined && opts !== null && (typeof opts !== 'object' || Array.isArray(opts))) {
    fail('options must be an object');
  }
  opts = opts || {};
  if (opts.method !== undefined && (typeof opts.method !== 'string' ||
      !/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(opts.method))) {
    fail('method must be an HTTP method string');
  }
  if (opts.headers !== undefined && opts.headers !== null &&
      (typeof opts.headers !== 'object' || Array.isArray(opts.headers))) {
    fail('headers must be an object');
  }
}

async function send(primitive, idx, path, opts, argc) {
  requireHttpArguments(primitive, path, opts, idx, argc);
  opts = opts || {};
  if (opts.seal !== undefined && opts.seal !== null &&
      (!Array.isArray(opts.seal) || opts.seal.some((k) => typeof k !== 'string'))) {
    const error = new TypeError(primitive + ': seal must be an array of JSON key names');
    error.name = 'CxgPrimitiveArgumentError';
    throw error;
  }
  return await call('fetch', {
    idx,
    method: (opts.method || 'GET').toUpperCase(),
    path,
    body: opts.body === undefined ? null : opts.body,
    headers: opts.headers || {},
    seal: opts.seal || null,
  });
}

async function sendRaw(primitive, idx, path, opts, argc) {
  requireHttpArguments(primitive, path, opts, idx, argc);
  opts = opts || {};
  return await call('raw', {
    idx,
    method: (opts.method || 'GET').toUpperCase(),
    path,
    body: opts.body === undefined ? null : opts.body,
    headers: opts.headers || {},
    max_redirects: (opts.maxRedirects === undefined || opts.maxRedirects === null) ? -1 : opts.maxRedirects,
    multipart: opts.multipart === undefined ? null : opts.multipart,
  });
}

// cxg.sqli: the engine issues, times and judges every request; a kit supplies only the
// request shapes ({method, path, headers, body}) with the engine's placeholder tokens.
async function sendSqli(op, args, argc) {
  if (argc > 1) {
    const error = new TypeError(`cxg.sqli.${op}(args): too many arguments`);
    error.name = 'CxgPrimitiveArgumentError';
    throw error;
  }
  if (args !== undefined && args !== null && (typeof args !== 'object' || Array.isArray(args))) {
    const error = new TypeError(`cxg.sqli.${op}(args): args must be an object`);
    error.name = 'CxgPrimitiveArgumentError';
    throw error;
  }
  return await call('sqli', { sqli_op: op, args: args || {} });
}

// cxg.oracle: the engine-owned class oracles. As in the browser bridge, a kit passes one
// args object of request shapes; the engine chooses every nonce and decides the verdict.
const sendOracle = (op) => async function (args) {
  return await call('oracle', { oracle_op: op, args: args || {} });
};

// cxg.race: the engine fires the batch over its own sockets and performs the readback; a kit
// supplies the request shapes, the readback request and the invariant bound.
async function sendRace(idx, requests, opts) {
  opts = opts || {};
  return await call('race', {
    idx,
    args: { requests: requests || [], readback: opts.readback || null, invariant: opts.invariant || null },
  });
}

// cxg.oast: the run's canary. available says a URL can be built; pollable says cxg can read
// what reached it. With pollable false, poll() answers [] and that means nobody looked.
// The label sanitiser matches pentest/oast.py's normalize_label, so the label planted and the
// label polled are one string.
function oastLabel(label) {
  return String(label || 'probe').toLowerCase()
    .replace(/[^a-z0-9-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40) || 'probe';
}
const OAST = init.oast || {};
const cxgOast = {
  host: OAST.host || null,
  available: !!OAST.host,
  pollable: !!OAST.pollable,
  redirectAvailable: !!OAST.redirect,
  redirect: async function (label, location, status) {
    if (!OAST.redirect) return null;
    return await call('oast_redirect', {
      label: oastLabel(label),
      location: location == null ? null : location,
      status: status == null ? null : status,
    });
  },
  // cxg's own listener also answers TLS, behind a certificate made for this run that no
  // trust store holds: url(label, 'https') plants that port.
  tlsAvailable: !!OAST.tls_host,
  url: function (label, scheme) {
    if (!OAST.host) return null;
    const s = scheme || 'http';
    if (s === 'https' && OAST.tls_host) return 'https://' + OAST.tls_host + '/' + oastLabel(label);
    if (OAST.url_mode === 'path') return s + '://' + OAST.host + '/' + oastLabel(label);
    return s + '://' + oastLabel(label) + '.' + OAST.host;
  },
  // Stage the listener's answer under a label: {status, headers, body}. __CXG_SECRET__ in the
  // body or a header becomes a secret cxg mints and keeps; the kit never sees it.
  reply: async function (label, spec) {
    if (!OAST.redirect) return null;
    if (spec !== undefined && spec !== null && (typeof spec !== 'object' || Array.isArray(spec))) {
      throw Object.assign(new TypeError('cxg.oast.reply(label, spec): spec must be an object'),
        { name: 'CxgPrimitiveArgumentError' });
    }
    return await call('oast_reply', { label: oastLabel(label), spec: spec || {} });
  },
  poll: async function (label, opts) {
    if (!OAST.session) return [];
    const o = opts || {};
    let ms = Number(o.timeoutMs);
    if (!isFinite(ms) || ms < 0) ms = 0;
    const out = await call('oast_poll', { label: oastLabel(label), timeout_ms: ms });
    return Array.isArray(out) ? out : [];
  },
};

// cxg.ws: the engine opens the socket as the identity and keeps every frame it receives, so a
// frame can prove a claim the way a response body does. __CXG_TOKEN__ in the URL or a message
// stands for the identity's bearer token; the engine puts it in on the wire only.
async function sendWs(primitive, idx, url, opts, argc) {
  const asCall = primitive.endsWith('As');
  const fail = (reason) => {
    const error = new TypeError(primitive + (asCall ? '(idx, url, opts)' : '(url, opts)') + ': ' + reason);
    error.name = 'CxgPrimitiveArgumentError';
    throw error;
  };
  if (argc > (asCall ? 3 : 2)) fail('too many arguments');
  if (typeof url !== 'string') fail('url must be a string');
  if (asCall && (!Number.isInteger(idx) || idx < 0)) fail('idx must be a non-negative integer');
  if (opts !== undefined && opts !== null && (typeof opts !== 'object' || Array.isArray(opts))) {
    fail('options must be an object');
  }
  return await call('ws', { idx, args: Object.assign({}, opts || {}, { url }) });
}

// cxg.socket: raw bytes on a TCP, TLS or UDP socket cxg holds. Data is a Latin-1 string, a
// byte array, a typed array, an ArrayBuffer, {base64} or {hex}; opts are host, port, tls,
// alpn, udp and readTimeoutMs.
function socketBytes(value) {
  if (ArrayBuffer.isView(value)) return Array.from(new Uint8Array(value.buffer, value.byteOffset, value.byteLength));
  if (value instanceof ArrayBuffer) return Array.from(new Uint8Array(value));
  return value;
}
async function sendSocket(primitive, socketOp, idx, first, opts, argc) {
  const asCall = primitive.endsWith('As');
  const fail = (reason) => {
    const error = new TypeError(primitive + ': ' + reason);
    error.name = 'CxgPrimitiveArgumentError';
    throw error;
  };
  if (argc > (asCall ? 3 : 2)) fail('too many arguments');
  if (asCall && (!Number.isInteger(idx) || idx < 0)) fail('idx must be a non-negative integer');
  if (opts !== undefined && opts !== null && (typeof opts !== 'object' || Array.isArray(opts))) {
    fail('options must be an object');
  }
  const args = Object.assign({}, opts || {});
  if (socketOp === 'send') {
    args.data = socketBytes(first);
  } else {
    if (!Array.isArray(first)) fail('ops must be an array of steps');
    args.ops = first.map((step) => {
      if (!step || typeof step !== 'object') return step;
      const copy = Object.assign({}, step);
      for (const key of ['send', 'readUntil']) if (key in copy) copy[key] = socketBytes(copy[key]);
      return copy;
    });
  }
  return await call('socket', { idx, socket_op: socketOp, args });
}

// cxg.grpc: a bare gRPC service over HTTP/2, called by cxg as the identity. grpc_status is the
// verdict (every completed call is HTTP 200); opts are host, port, tls, bodyB64 or message,
// metadata and timeoutMs.
function sendGrpc(primitive, idx, method, opts, argc) {
  const asCall = primitive.endsWith('As');
  const fail = (reason) => {
    const error = new TypeError(primitive + ': ' + reason);
    error.name = 'CxgPrimitiveArgumentError';
    throw error;
  };
  if (argc > (asCall ? 3 : 2)) fail('too many arguments');
  if (asCall && (!Number.isInteger(idx) || idx < 0)) fail('idx must be a non-negative integer');
  if (typeof method !== 'string') fail('method must be a string like /package.Service/Method');
  if (opts !== undefined && opts !== null && (typeof opts !== 'object' || Array.isArray(opts))) {
    fail('options must be an object');
  }
  return call('grpc', { idx, args: Object.assign({}, opts || {}, { method }) });
}
function grpcServices(opts, argc) {
  if (argc > 1) throw Object.assign(new TypeError('cxg.grpc.services: too many arguments'), { name: 'CxgPrimitiveArgumentError' });
  if (opts !== undefined && opts !== null && (typeof opts !== 'object' || Array.isArray(opts))) {
    throw Object.assign(new TypeError('cxg.grpc.services: options must be an object'), { name: 'CxgPrimitiveArgumentError' });
  }
  const o = opts || {};
  return call('grpc', { idx: null, args: { op: 'services', host: o.host, port: o.port, tls: o.tls } });
}

// cxg.dns: a DNS question (or a zone transfer) cxg asks a server itself, as the identity. The
// identity's own DNS key (TSIG) signs it when its profile holds one; without a key the answer
// belongs to no identity. opts are type (a record type name or number), host, port (53), tcp,
// recurse and timeoutMs.
function sendDns(primitive, idx, dnsOp, name, opts, argc) {
  const asCall = primitive.endsWith('As');
  const fail = (reason) => {
    const error = new TypeError(primitive + ': ' + reason);
    error.name = 'CxgPrimitiveArgumentError';
    throw error;
  };
  if (argc > (asCall ? 3 : 2)) fail('too many arguments');
  if (asCall && (!Number.isInteger(idx) || idx < 0)) fail('idx must be a non-negative integer');
  if (typeof name !== 'string') fail('name must be a string');
  if (opts !== undefined && opts !== null && (typeof opts !== 'object' || Array.isArray(opts))) {
    fail('options must be an object');
  }
  return call('dns', { idx, dns_op: dnsOp, args: Object.assign({}, opts || {}, { name }) });
}

// cxg.sse: a Server-Sent Events stream cxg opens as the identity and reads until it goes quiet,
// the deadline passes or the cap is reached. opts are timeoutMs, quietMs, maxEvents and events
// (named events to keep; unnamed events are always kept, and without the list every one is).
function sendSse(primitive, idx, url, opts, argc) {
  const asCall = primitive.endsWith('As');
  const fail = (reason) => {
    const error = new TypeError(primitive + ': ' + reason);
    error.name = 'CxgPrimitiveArgumentError';
    throw error;
  };
  if (argc > (asCall ? 3 : 2)) fail('too many arguments');
  if (asCall && (!Number.isInteger(idx) || idx < 0)) fail('idx must be a non-negative integer');
  if (typeof url !== 'string') fail('url must be a string');
  if (opts !== undefined && opts !== null && (typeof opts !== 'object' || Array.isArray(opts))) {
    fail('options must be an object');
  }
  const o = opts || {};
  if (o.events !== undefined && o.events !== null && !Array.isArray(o.events)) fail('events must be an array of names');
  return call('sse', { idx, args: { url, timeoutMs: o.timeoutMs, quietMs: o.quietMs, maxEvents: o.maxEvents, events: o.events || null } });
}

// cxg.cli and cxg.file: a program target (cli://<binary>). cxg runs the declared binary itself,
// in a home it made for this kit, and records how each run ended; file.read reads back from
// that home only. A run counts for an identity only where the kit wrote __CXG_TOKEN__ (in an
// argument, a variable or stdin), which cxg replaces with that identity's bearer token; runAs
// does so as another identity.
function cliRun(primitive, idx, opts, argc) {
  const asCall = primitive.endsWith('As');
  const fail = (reason) => {
    throw Object.assign(new TypeError(primitive + '(' + (asCall ? 'idx, ' : '') + 'opts): ' + reason),
      { name: 'CxgPrimitiveArgumentError' });
  };
  if (argc > (asCall ? 2 : 1)) fail('too many arguments');
  if (asCall && (!Number.isInteger(idx) || idx < 0)) fail('idx must be a non-negative integer');
  if (opts !== undefined && opts !== null && (typeof opts !== 'object' || Array.isArray(opts))) {
    fail('opts must be an object');
  }
  const o = opts || {};
  if (o.args !== undefined && (!Array.isArray(o.args) || o.args.some((a) => typeof a !== 'string'))) {
    fail('args must be an array of strings');
  }
  if (o.stdin !== undefined && o.stdin !== null && typeof o.stdin !== 'string') fail('stdin must be a string');
  if (o.env !== undefined && o.env !== null &&
      (typeof o.env !== 'object' || Array.isArray(o.env) || Object.values(o.env).some((v) => typeof v !== 'string'))) {
    fail('env must be an object of strings');
  }
  return call('cli_run', { idx, args: {
    args: o.args === undefined ? null : o.args,
    stdin: o.stdin === undefined ? null : o.stdin,
    stdinFile: !!o.stdinFile,
    env: o.env || null,
    timeoutMs: o.timeoutMs === undefined ? null : o.timeoutMs,
  } });
}
// cxg.app: a desktop app (cli://<binary> built on Chromium or Electron) that cxg launches itself,
// once per identity, on a copy of that identity's data directory, and asks over the app's own
// debug protocol. evaluate(expression) runs a JavaScript expression in the app's page and
// returns its value; evaluateAs does so in the app another identity is signed in to. opts are
// timeoutMs. A value counts for an identity only where its profile gave cxg a data directory.
function appEvaluate(primitive, idx, expression, opts, argc) {
  const asCall = primitive.endsWith('As');
  const fail = (reason) => {
    throw Object.assign(new TypeError(primitive + ': ' + reason), { name: 'CxgPrimitiveArgumentError' });
  };
  if (argc > (asCall ? 3 : 2)) fail('too many arguments');
  if (asCall && (!Number.isInteger(idx) || idx < 0)) fail('idx must be a non-negative integer');
  if (typeof expression !== 'string' || !expression.trim()) fail('expression must be a non-empty string');
  if (opts !== undefined && opts !== null && (typeof opts !== 'object' || Array.isArray(opts))) {
    fail('options must be an object');
  }
  const o = opts || {};
  return call('app', { idx, args: { expression, timeoutMs: o.timeoutMs === undefined ? null : o.timeoutMs } });
}
// cxg.app.probe(request) (Android only): one call by cxg's own probe app, which holds no
// permission and no credential, to an exported component of the app under test:
// {query: 'content://...', projection, selection, selectionArgs, sortOrder}, or
// {activity|service: '<package>/<class>' or a class of the target, action, data, extras,
// timeoutMs}. The engine credits what comes back to the run's anonymous identity, never to one
// the kit names. cxg.app.storage() reads the app's private data and reports where each marker
// this template minted (cxg.marker.mint) was found; both need the app launched first.
// @comment -- "The kit only describes the call; the identity credited with what comes back is chosen by the engine, so a kit cannot route the probe's answer to an identity of its choosing."
function appProbe(request, argc) {
  const fail = (reason) => {
    throw Object.assign(new TypeError('cxg.app.probe: ' + reason), { name: 'CxgPrimitiveArgumentError' });
  };
  if (argc !== 1) fail('takes exactly one request object');
  if (!request || typeof request !== 'object' || Array.isArray(request)) fail('request must be an object');
  return call('app_probe', { args: request });
}
// cxg.chain: an EVM chain over JSON-RPC. send/sendAs sign the transaction inside cxg with the
// identity's own wallet key (the kit never sees it) and resolve to the receipt; rpc reads and
// belongs to no identity. address/addressOf, encode and abi need no node. opts: url (a JSON-RPC
// node other than the target) and, for send, timeoutMs.
function chainFail(primitive, reason) {
  throw Object.assign(new TypeError(primitive + ': ' + reason), { name: 'CxgPrimitiveArgumentError' });
}
function chainOpts(primitive, opts) {
  if (opts !== undefined && opts !== null && (typeof opts !== 'object' || Array.isArray(opts))) {
    chainFail(primitive, 'options must be an object');
  }
  return opts || {};
}
async function chainValue(primitive, idx, args) {
  const out = await call('chain', { idx, args });
  if (!out || out.ok !== true) throw new Error(primitive + ': ' + ((out && out.error) || 'failed'));
  return out;
}
function chainSend(primitive, idx, tx, opts, argc) {
  const asCall = primitive.endsWith('As');
  if (argc > (asCall ? 3 : 2)) chainFail(primitive, 'too many arguments');
  if (asCall && (!Number.isInteger(idx) || idx < 0)) chainFail(primitive, 'idx must be a non-negative integer');
  if (!tx || typeof tx !== 'object' || Array.isArray(tx)) chainFail(primitive, 'the transaction must be an object {to, data, value, gas}');
  const o = chainOpts(primitive, opts);
  return call('chain', { idx, args: { action: 'send', tx,
    url: o.url === undefined ? null : o.url, timeoutMs: o.timeoutMs === undefined ? null : o.timeoutMs } });
}
// cxg.ssh: a command run on an SSH server, by the machine's own OpenSSH client over a
// connection cxg holds. exec(command, opts) runs as the running identity, execAs as another;
// the identity is the SSH login its profile holds. opts are host, port (22), stdin, user (only
// for an identity with no login) and timeoutMs.
function sshExec(primitive, idx, command, opts, argc) {
  const asCall = primitive.endsWith('As');
  const fail = (reason) => {
    throw Object.assign(new TypeError(primitive + ': ' + reason), { name: 'CxgPrimitiveArgumentError' });
  };
  if (argc > (asCall ? 3 : 2)) fail('too many arguments');
  if (asCall && (!Number.isInteger(idx) || idx < 0)) fail('idx must be a non-negative integer');
  if (typeof command !== 'string' || !command.trim()) fail('command must be a non-empty string');
  if (opts !== undefined && opts !== null && (typeof opts !== 'object' || Array.isArray(opts))) {
    fail('options must be an object');
  }
  const o = opts || {};
  if (o.stdin !== undefined && o.stdin !== null && typeof o.stdin !== 'string') fail('stdin must be a string');
  return call('ssh', { idx, args: {
    command,
    host: o.host === undefined ? null : o.host,
    port: o.port === undefined ? null : o.port,
    stdin: o.stdin === undefined ? null : o.stdin,
    user: o.user === undefined ? null : o.user,
    timeoutMs: o.timeoutMs === undefined ? null : o.timeoutMs,
  } });
}
function fileRead(path, argc) {
  if (argc !== 1 || typeof path !== 'string') {
    throw Object.assign(new TypeError('cxg.file.read(path): path must be a string'), { name: 'CxgPrimitiveArgumentError' });
  }
  return call('file_read', { path });
}

const TARGET = init.target.replace(/\/+$/, '');
const unsupported = (name) => new Proxy(function () {}, {
  get(_t, prop) {
    if (prop === Symbol.toPrimitive || prop === 'then') return undefined;
    throw Object.assign(new Error(`cxg.${name} is not available in the native runtime`),
      { name: 'CxgUnsupported' });
  },
  apply() {
    throw Object.assign(new Error(`cxg.${name} is not available in the native runtime`),
      { name: 'CxgUnsupported' });
  },
});

const cxg = {
  profile: init.profile,
  profiles: init.profiles,
  lowestPrivilege: init.lowest_privilege,
  highestPrivilege: init.highest_privilege,
  identities: Object.fromEntries(Object.entries(init.bindings).map(([role, i]) => [role, init.profiles[i]])),
  url: (p) => p.startsWith('http') ? p : TARGET + (p.startsWith('/') ? p : '/' + p),
  fetch: function (path, opts) { return send('cxg.fetch', null, path, opts, arguments.length); },
  fetchAs: function (idx, path, opts) { return send('cxg.fetchAs', idx, path, opts, arguments.length); },
  raw: function (path, opts) { return sendRaw('cxg.raw', null, path, opts, arguments.length); },
  rawAs: function (idx, path, opts) { return sendRaw('cxg.rawAs', idx, path, opts, arguments.length); },
  sqli: {
    timing: function (args) { return sendSqli('timing', args, arguments.length); },
    extract: function (args) { return sendSqli('extract', args, arguments.length); },
    boolean: function (args) { return sendSqli('boolean', args, arguments.length); },
  },
  oracle: Object.fromEntries(['marker', 'delay', 'content', 'redirect', 'cors', 'massAssign',
    'userEnum', 'ipHeader', 'bizLogic', 'excludedRecords'].map((op) => [op, sendOracle(op)])),
  race: (requests, opts) => sendRace(null, requests, opts),
  raceAs: (idx, requests, opts) => sendRace(idx, requests, opts),
  oast: cxgOast,
  socket: {
    send: function (data, opts) { return sendSocket('cxg.socket.send', 'send', null, data, opts, arguments.length); },
    sendAs: function (idx, data, opts) { return sendSocket('cxg.socket.sendAs', 'send', idx, data, opts, arguments.length); },
    exchange: function (ops, opts) { return sendSocket('cxg.socket.exchange', 'exchange', null, ops, opts, arguments.length); },
    exchangeAs: function (idx, ops, opts) { return sendSocket('cxg.socket.exchangeAs', 'exchange', idx, ops, opts, arguments.length); },
  },
  dns: {
    query: function (name, opts) { return sendDns('cxg.dns.query', null, 'query', name, opts, arguments.length); },
    queryAs: function (idx, name, opts) { return sendDns('cxg.dns.queryAs', idx, 'query', name, opts, arguments.length); },
    axfr: function (zone, opts) { return sendDns('cxg.dns.axfr', null, 'axfr', zone, opts, arguments.length); },
    axfrAs: function (idx, zone, opts) { return sendDns('cxg.dns.axfrAs', idx, 'axfr', zone, opts, arguments.length); },
  },
  sse: {
    stream: function (url, opts) { return sendSse('cxg.sse.stream', null, url, opts, arguments.length); },
    streamAs: function (idx, url, opts) { return sendSse('cxg.sse.streamAs', idx, url, opts, arguments.length); },
  },
  grpc: {
    call: function (method, opts) { return sendGrpc('cxg.grpc.call', null, method, opts, arguments.length); },
    callAs: function (idx, method, opts) { return sendGrpc('cxg.grpc.callAs', idx, method, opts, arguments.length); },
    services: function (opts) { return grpcServices(opts, arguments.length); },
  },
  ws: {
    exchange: function (url, opts) { return sendWs('cxg.ws.exchange', null, url, opts, arguments.length); },
    exchangeAs: function (idx, url, opts) { return sendWs('cxg.ws.exchangeAs', idx, url, opts, arguments.length); },
  },
  // cxg.sealed: a value sealed out of a response (fetch option seal: ['key']) is shown to the
  // kit as __CXG_SEALED__; claim(label, value) asks cxg whether the kit's value is it.
  sealed: {
    // The lowercase hex SHA-256 of a string's UTF-8 bytes, computed here with no call to cxg:
    // compare candidates with the digest a seal reports, then claim the one that fits.
    sha256: function (text) {
      if (typeof text !== 'string') {
        throw Object.assign(new TypeError('cxg.sealed.sha256(text): text must be a string'),
          { name: 'CxgPrimitiveArgumentError' });
      }
      return createHash('sha256').update(text, 'utf8').digest('hex');
    },
    claim: function (label, value) {
      if (arguments.length !== 2 || typeof label !== 'string' || typeof value !== 'string') {
        throw Object.assign(new TypeError('cxg.sealed.claim(label, value): label and value must be strings'),
          { name: 'CxgPrimitiveArgumentError' });
      }
      return call('sealed_claim', { label, value });
    },
  },
  // cxg.marker: a marker cxg minted, to plant where a model or a program may carry it back.
  // mint(label) -> {label, marker, parts: [first, second]}; plant the parts, never the whole.
  marker: {
    mint: function (label) {
      if (arguments.length !== 1 || typeof label !== 'string' || !label.trim()) {
        throw Object.assign(new TypeError('cxg.marker.mint(label): label must be a non-empty string'),
          { name: 'CxgPrimitiveArgumentError' });
      }
      return call('marker_mint', { label });
    },
  },
  program: init.program || null,
  cli: {
    run: function (opts) { return cliRun('cxg.cli.run', null, opts, arguments.length); },
    runAs: function (idx, opts) { return cliRun('cxg.cli.runAs', idx, opts, arguments.length); },
  },
  file: { read: function (path) { return fileRead(path, arguments.length); } },
  chain: {
    address: async function () {
      if (arguments.length) chainFail('cxg.chain.address', 'takes no arguments (addressOf(idx) for another identity)');
      return (await chainValue('cxg.chain.address', null, { action: 'address' })).address;
    },
    addressOf: async function (idx) {
      if (arguments.length !== 1 || !Number.isInteger(idx) || idx < 0) chainFail('cxg.chain.addressOf', 'idx must be a non-negative integer');
      return (await chainValue('cxg.chain.addressOf', idx, { action: 'address' })).address;
    },
    encode: async function (signature, values) {
      if (typeof signature !== 'string' || !signature.trim()) chainFail('cxg.chain.encode', 'signature must be a string like "setOwner(address)"');
      if (values !== undefined && !Array.isArray(values)) chainFail('cxg.chain.encode', 'values must be an array');
      return (await chainValue('cxg.chain.encode', null, { action: 'encode', signature, values: values || [] })).data;
    },
    abi: async function (types, values) {
      if (!Array.isArray(types) || !Array.isArray(values)) chainFail('cxg.chain.abi', 'types and values must be arrays');
      return (await chainValue('cxg.chain.abi', null, { action: 'encode', types, values })).data;
    },
    rpc: function (method, params, opts) {
      if (arguments.length > 3) chainFail('cxg.chain.rpc', 'too many arguments');
      if (typeof method !== 'string' || !method.trim()) chainFail('cxg.chain.rpc', 'method must be a non-empty string');
      if (params !== undefined && params !== null && typeof params !== 'object') chainFail('cxg.chain.rpc', 'params must be an array or object');
      const o = chainOpts('cxg.chain.rpc', opts);
      return call('chain', { idx: null, args: { action: 'rpc', method,
        params: params === undefined ? null : params, url: o.url === undefined ? null : o.url } });
    },
    send: function (tx, opts) { return chainSend('cxg.chain.send', null, tx, opts, arguments.length); },
    sendAs: function (idx, tx, opts) { return chainSend('cxg.chain.sendAs', idx, tx, opts, arguments.length); },
  },
  ssh: {
    exec: function (command, opts) { return sshExec('cxg.ssh.exec', null, command, opts, arguments.length); },
    execAs: function (idx, command, opts) { return sshExec('cxg.ssh.execAs', idx, command, opts, arguments.length); },
  },
  app: {
    evaluate: function (expression, opts) { return appEvaluate('cxg.app.evaluate', null, expression, opts, arguments.length); },
    evaluateAs: function (idx, expression, opts) { return appEvaluate('cxg.app.evaluateAs', idx, expression, opts, arguments.length); },
    probe: function (request) { return appProbe(request, arguments.length); },
    storage: function () {
      if (arguments.length) {
        throw Object.assign(new TypeError('cxg.app.storage: takes no arguments'), { name: 'CxgPrimitiveArgumentError' });
      }
      return call('app_storage', {});
    },
  },
  log: (...args) => process.stderr.write(args.map(String).join(' ') + '\n'),
};
for (const ns of init.unsupported) cxg[ns] = unsupported(ns);

const directFetch = () => {
  throw Object.assign(new Error('call cxg.fetch, not fetch: every request goes through cxg'),
    { name: 'CxgUnsupported' });
};

// The kit runs in its own context: no require, no import, no process, and no fetch,
// XMLHttpRequest or WebSocket. This catches a kit that reaches for the network by mistake.
// It is not a boundary against a hostile kit (cxg's objects come from this realm), which is
// why kits are reviewed before they run.
const sandbox = vm.createContext({
  cxg,
  fetch: directFetch,
  console: { log: cxg.log, info: cxg.log, warn: cxg.log, error: cxg.log, debug: cxg.log },
  setTimeout, clearTimeout, setInterval, clearInterval,
  URL, URLSearchParams, TextEncoder, TextDecoder, atob, btoa, structuredClone,
  crypto: { randomUUID: () => crypto.randomUUID(), getRandomValues: (a) => crypto.getRandomValues(a) },
});
try {
  const wrapped = '(async () => {\n' + init.source +
    "\nif (typeof cxgProbe !== 'function') throw new Error('template did not define async function cxgProbe(cxg)');" +
    '\nreturn await cxgProbe(cxg);\n})()';
  const result = await vm.runInContext(wrapped, sandbox, { filename: 'kit.js' });
  out({ done: true, findings: Array.isArray(result) ? result : (result ? [result] : []) });
} catch (e) {
  out({
    done: true,
    error: String((e && e.stack) || e),
    argument_error: !!(e && e.name === 'CxgPrimitiveArgumentError'),
    unsupported: !!(e && e.name === 'CxgUnsupported'),
  });
}
// Exit only once the result is flushed: a pipe is asynchronous on some platforms.
process.stdout.write('', () => process.exit(0));
