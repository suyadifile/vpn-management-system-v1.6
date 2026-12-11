/**
 * Browser-side WebAuthn client for VPN Management System V1.6.
 * Uses native navigator.credentials APIs; cryptographic verification stays server-side.
 * Access tokens are held in memory by the caller and are never written to browser storage.
 */

const b64urlToBytes = (value) => {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]+$/.test(value)) {
    throw new TypeError("Invalid base64url value from server");
  }
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - value.length % 4) % 4);
  const binary = atob(base64);
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
};

const bytesToB64url = (value) => {
  const bytes = value instanceof ArrayBuffer ? new Uint8Array(value) : new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) binary += String.fromCharCode(bytes[i]);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
};

function credentialDescriptorFromJSON(item) {
  return { ...item, id: b64urlToBytes(item.id) };
}

function creationOptionsFromJSON(options) {
  const publicKey = { ...options, challenge: b64urlToBytes(options.challenge) };
  if (publicKey.user?.id) publicKey.user = { ...publicKey.user, id: b64urlToBytes(publicKey.user.id) };
  if (Array.isArray(publicKey.excludeCredentials)) {
    publicKey.excludeCredentials = publicKey.excludeCredentials.map(credentialDescriptorFromJSON);
  }
  return publicKey;
}

function requestOptionsFromJSON(options) {
  const publicKey = { ...options, challenge: b64urlToBytes(options.challenge) };
  if (Array.isArray(publicKey.allowCredentials)) {
    publicKey.allowCredentials = publicKey.allowCredentials.map(credentialDescriptorFromJSON);
  }
  return publicKey;
}

function serializeCredential(credential) {
  if (!credential || !credential.response) throw new TypeError("Authenticator returned no credential");
  const response = credential.response;
  const serializedResponse = {
    clientDataJSON: bytesToB64url(response.clientDataJSON),
  };
  if (response.attestationObject) {
    serializedResponse.attestationObject = bytesToB64url(response.attestationObject);
    if (typeof response.getTransports === "function") serializedResponse.transports = response.getTransports();
  } else {
    if (response.authenticatorData) serializedResponse.authenticatorData = bytesToB64url(response.authenticatorData);
    if (response.signature) serializedResponse.signature = bytesToB64url(response.signature);
    if (response.userHandle) serializedResponse.userHandle = bytesToB64url(response.userHandle);
  }
  return {
    id: credential.id,
    rawId: bytesToB64url(credential.rawId),
    type: credential.type,
    response: serializedResponse,
    clientExtensionResults: credential.getClientExtensionResults?.() ?? {},
    authenticatorAttachment: credential.authenticatorAttachment ?? null,
  };
}

async function apiRequest(path, { apiBase = "", accessToken, stepUpToken, body, method = "POST" } = {}) {
  const headers = { Accept: "application/json" };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (accessToken) headers.Authorization = `Bearer ${accessToken}`;
  if (stepUpToken) headers["X-MFA-Step-Up"] = stepUpToken;
  const response = await fetch(`${apiBase}${path}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    credentials: "same-origin",
    cache: "no-store",
  });
  const data = response.status === 204 ? null : await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = new Error(data.detail || `Request failed (${response.status})`);
    error.status = response.status;
    error.data = data;
    throw error;
  }
  return data;
}

export function isWebAuthnAvailable() {
  return typeof window !== "undefined" && !!window.PublicKeyCredential &&
    !!navigator.credentials?.create && !!navigator.credentials?.get && window.isSecureContext;
}

export async function registerPasskey({ apiBase = "", accessToken, password, label = "Passkey", stepUpToken }) {
  if (!isWebAuthnAvailable()) throw new Error("Passkeys require a supported browser in a secure context (HTTPS or localhost)");
  const issued = await apiRequest("/v1/auth/mfa/webauthn/register/options", {
    apiBase, accessToken, stepUpToken, body: { password, label },
  });
  const credential = await navigator.credentials.create({ publicKey: creationOptionsFromJSON(issued.publicKey) });
  if (!credential) throw new Error("Passkey registration was cancelled");
  return apiRequest("/v1/auth/mfa/webauthn/register/verify", {
    apiBase, accessToken, body: { challenge_id: issued.challenge_id, credential: serializeCredential(credential) },
  });
}

export async function loginWithPasskey({ apiBase = "", email, password }) {
  if (!isWebAuthnAvailable()) throw new Error("Passkeys require a supported browser in a secure context (HTTPS or localhost)");
  const login = await apiRequest("/v1/auth/login", { apiBase, body: { email, password } });
  if (!login.mfa_required) return login;
  const issued = await apiRequest("/v1/auth/mfa/webauthn/login/options", {
    apiBase, body: { challenge_token: login.challenge_token },
  });
  const credential = await navigator.credentials.get({ publicKey: requestOptionsFromJSON(issued.publicKey) });
  if (!credential) throw new Error("Passkey authentication was cancelled");
  return apiRequest("/v1/auth/mfa/webauthn/login/verify", {
    apiBase, body: {
      challenge_token: login.challenge_token,
      challenge_id: issued.challenge_id,
      credential: serializeCredential(credential),
    },
  });
}

export async function createPasskeyStepUp({ apiBase = "", accessToken }) {
  if (!isWebAuthnAvailable()) throw new Error("Passkeys require a supported browser in a secure context (HTTPS or localhost)");
  const issued = await apiRequest("/v1/auth/mfa/webauthn/step-up/options", { apiBase, accessToken });
  const credential = await navigator.credentials.get({ publicKey: requestOptionsFromJSON(issued.publicKey) });
  if (!credential) throw new Error("Passkey verification was cancelled");
  return apiRequest("/v1/auth/mfa/webauthn/step-up/verify", {
    apiBase, accessToken,
    body: { challenge_id: issued.challenge_id, credential: serializeCredential(credential) },
  });
}

export async function listPasskeys({ apiBase = "", accessToken }) {
  return apiRequest("/v1/auth/mfa/webauthn/credentials", { apiBase, accessToken, method: "GET" });
}

export async function revokePasskey({ apiBase = "", accessToken, credentialUUID, password, stepUpToken }) {
  return apiRequest(`/v1/auth/mfa/webauthn/credentials/${encodeURIComponent(credentialUUID)}`, {
    apiBase, accessToken, stepUpToken, method: "DELETE", body: { password },
  });
}

export const __test = Object.freeze({ b64urlToBytes, bytesToB64url, creationOptionsFromJSON, requestOptionsFromJSON, serializeCredential });
