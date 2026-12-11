import { isWebAuthnAvailable, loginWithPasskey, registerPasskey, createPasskeyStepUp, listPasskeys } from "./webauthn-client.js";

let accessToken = null;
const byId = (id) => document.getElementById(id);
const status = (message) => { byId("status").textContent = message; };
const setBusy = (busy) => document.querySelectorAll("button").forEach((button) => { button.disabled = busy || (button.id !== "login" && !accessToken); });
const showError = (error) => status(`${error.message}${error.status ? ` (HTTP ${error.status})` : ""}`);

if (!isWebAuthnAvailable()) status("Browser tidak mendukung WebAuthn atau halaman tidak berada pada secure context. Gunakan HTTPS atau localhost.");

byId("login").addEventListener("click", async () => {
  setBusy(true);
  try {
    const result = await loginWithPasskey({ email: byId("email").value.trim(), password: byId("password").value });
    if (result.mfa_required) throw new Error("Akun memerlukan faktor MFA lain. Login TOTP/recovery belum disediakan oleh demo ini.");
    accessToken = result.access_token;
    byId("register").disabled = false; byId("stepup").disabled = false; byId("list").disabled = false; byId("logout").disabled = false;
    status("Login berhasil. Access token hanya berada di memori halaman.");
  } catch (error) { showError(error); }
  finally { setBusy(false); }
});

byId("register").addEventListener("click", async () => {
  setBusy(true);
  try {
    const result = await registerPasskey({ accessToken, password: byId("password").value, label: byId("label").value.trim() || "Passkey" });
    status(`Passkey terdaftar. Credential ID: ${result.credential_id}`);
  } catch (error) { showError(error); }
  finally { setBusy(false); }
});

byId("stepup").addEventListener("click", async () => {
  setBusy(true);
  try {
    const result = await createPasskeyStepUp({ accessToken });
    status(`Step-up berhasil. Berlaku sampai ${result.expires_at || "sesuai TTL server"}.`);
  } catch (error) { showError(error); }
  finally { setBusy(false); }
});

byId("list").addEventListener("click", async () => {
  setBusy(true);
  try { status(JSON.stringify(await listPasskeys({ accessToken }), null, 2)); }
  catch (error) { showError(error); }
  finally { setBusy(false); }
});

byId("logout").addEventListener("click", () => {
  accessToken = null;
  byId("register").disabled = true; byId("stepup").disabled = true; byId("list").disabled = true; byId("logout").disabled = true;
  status("Token lokal dihapus. Untuk mencabut sesi server, gunakan endpoint logout.");
});
