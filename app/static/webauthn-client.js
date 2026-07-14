// Minimal WebAuthn client helpers. Written manually (no library) so the
// base64url <-> ArrayBuffer conversions are visible for the report --
// this is exactly the wire format the WebAuthn spec / py_webauthn expect.

function base64urlToBuffer(base64url) {
  const padded = base64url.replace(/-/g, "+").replace(/_/g, "/");
  const pad = padded.length % 4 === 0 ? "" : "=".repeat(4 - (padded.length % 4));
  const raw = atob(padded + pad);
  const buffer = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) buffer[i] = raw.charCodeAt(i);
  return buffer.buffer;
}

function bufferToBase64url(buffer) {
  const bytes = new Uint8Array(buffer);
  let str = "";
  for (const b of bytes) str += String.fromCharCode(b);
  return btoa(str).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function log(msg) {
  const el = document.getElementById("status");
  if (el) el.textContent += msg + "\n";
  console.log(msg);
}

async function postJSON(url, body) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.detail || `${url} failed (${res.status})`);
  return data;
}

async function registerPasskey(username) {
  log(`Requesting registration options for "${username}"...`);
  const options = await postJSON("/webauthn/register/options", { username });

  const publicKey = {
    ...options,
    challenge: base64urlToBuffer(options.challenge),
    user: { ...options.user, id: base64urlToBuffer(options.user.id) },
    excludeCredentials: (options.excludeCredentials || []).map((c) => ({
      ...c,
      id: base64urlToBuffer(c.id),
    })),
  };

  log("Calling navigator.credentials.create() -- your authenticator prompt should appear now.");
  const credential = await navigator.credentials.create({ publicKey });

  const attestationResponse = credential.response;
  const payload = {
    id: credential.id,
    rawId: bufferToBase64url(credential.rawId),
    type: credential.type,
    response: {
      clientDataJSON: bufferToBase64url(attestationResponse.clientDataJSON),
      attestationObject: bufferToBase64url(attestationResponse.attestationObject),
    },
  };

  log("Sending attestation to server for verification...");
  const result = await postJSON("/webauthn/register/verify", { credential: payload });
  log("Registered: " + JSON.stringify(result));
  return result;
}

async function loginPasskey(username) {
  log(`Requesting authentication options for "${username}"...`);
  const options = await postJSON("/webauthn/login/options", { username });

  const publicKey = {
    ...options,
    challenge: base64urlToBuffer(options.challenge),
    allowCredentials: (options.allowCredentials || []).map((c) => ({
      ...c,
      id: base64urlToBuffer(c.id),
    })),
  };

  log("Calling navigator.credentials.get() -- your authenticator prompt should appear now.");
  const credential = await navigator.credentials.get({ publicKey });

  const assertionResponse = credential.response;
  const payload = {
    id: credential.id,
    rawId: bufferToBase64url(credential.rawId),
    type: credential.type,
    response: {
      clientDataJSON: bufferToBase64url(assertionResponse.clientDataJSON),
      authenticatorData: bufferToBase64url(assertionResponse.authenticatorData),
      signature: bufferToBase64url(assertionResponse.signature),
      userHandle: assertionResponse.userHandle
        ? bufferToBase64url(assertionResponse.userHandle)
        : null,
    },
  };

  log("Sending assertion to server for verification...");
  const result = await postJSON("/webauthn/login/verify", { credential: payload });
  log("Logged in: " + JSON.stringify(result));
  window.location.href = "/dashboard";
  return result;
}
