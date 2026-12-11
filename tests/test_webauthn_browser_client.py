from pathlib import Path
import shutil
import subprocess

from fastapi.testclient import TestClient


def test_webauthn_browser_harness_is_served_without_cache():
    from app.main import app
    client = TestClient(app)
    page = client.get("/webauthn-demo")
    assert page.status_code == 200
    assert "Passkey Test" in page.text
    assert page.headers.get("cache-control") == "no-store"
    assert "Content-Security-Policy" in page.headers
    script = client.get("/static/webauthn-client.js")
    assert script.status_code == 200
    assert "navigator.credentials.create" in script.text
    assert "navigator.credentials.get" in script.text
    demo_script = client.get("/static/webauthn-demo.js")
    assert demo_script.status_code == 200
    assert "localStorage" not in demo_script.text and "sessionStorage" not in demo_script.text


def test_browser_client_binary_conversions_and_option_normalization():
    node = shutil.which("node")
    if not node:
        import pytest
        pytest.skip("Node.js is not installed")
    root = Path(__file__).resolve().parents[1]
    script = r'''import { __test } from "./app/static/webauthn-client.js";
const encoded = "AQIDBA";
const decoded = __test.b64urlToBytes(encoded);
if ([...decoded].join(",") !== "1,2,3,4") throw new Error("base64url decode mismatch");
if (__test.bytesToB64url(decoded) !== encoded) throw new Error("base64url encode mismatch");
const creation = __test.creationOptionsFromJSON({challenge: encoded, user: {id: encoded}, excludeCredentials: [{id: encoded, type: "public-key"}]});
if (!(creation.challenge instanceof Uint8Array) || !(creation.user.id instanceof Uint8Array) || !(creation.excludeCredentials[0].id instanceof Uint8Array)) throw new Error("creation options were not normalized");
const request = __test.requestOptionsFromJSON({challenge: encoded, allowCredentials: [{id: encoded, type: "public-key"}]});
if (!(request.challenge instanceof Uint8Array) || !(request.allowCredentials[0].id instanceof Uint8Array)) throw new Error("request options were not normalized");
const serialized = __test.serializeCredential({id: encoded, rawId: decoded.buffer, type: "public-key", response: {clientDataJSON: decoded.buffer, attestationObject: decoded.buffer, getTransports: () => ["internal"]}, getClientExtensionResults: () => ({})});
if (serialized.rawId !== encoded || serialized.response.attestationObject !== encoded || serialized.response.transports[0] !== "internal") throw new Error("credential serialization mismatch");
console.log("browser-client-unit-tests: PASS");'''
    result = subprocess.run(
        [node, "--experimental-default-type=module", "--input-type=module", "-e", script],
        cwd=root, text=True, capture_output=True, check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "PASS" in result.stdout
