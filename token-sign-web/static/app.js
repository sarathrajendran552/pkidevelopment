(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);

  const form = $("sign-form");
  const statementInput = $("statement");
  const pinInput = $("pin");
  const counter = $("counter");
  const signButton = $("sign-button");
  const buttonLabel = signButton.querySelector(".button-label");
  const statusBox = $("status");
  const resultCard = $("result-card");
  const verifiedBadge = $("verified-badge");
  const resultStatement = $("result-statement");
  const resultDigest = $("result-digest");
  const resultSignature = $("result-signature");
  const certMeta = $("cert-meta");
  const resultCert = $("result-cert");
  const tokenLine = $("token-line");
  const mechanismLine = $("mechanism-line");
  const sampleButton = $("sample-button");
  const togglePinButton = $("toggle-pin");
  const copySignatureButton = $("copy-signature");
  const downloadSignatureButton = $("download-signature");
  const downloadCertButton = $("download-cert");
  const downloadJsonButton = $("download-json");

  let maxChars = 200;
  let currentResult = null;
  let busy = false;

  function setStatus(message, kind = "info") {
    if (!message) {
      statusBox.hidden = true;
      statusBox.textContent = "";
      statusBox.className = "status";
      return;
    }
    statusBox.hidden = false;
    statusBox.textContent = message;
    statusBox.className = `status ${kind}`;
  }

  function updateCounter() {
    const length = statementInput.value.length;
    counter.textContent = `${length} / ${maxChars}`;
    counter.style.color = length >= maxChars ? "#9b1c1c" : "";
  }

  function setBusy(value) {
    busy = value;
    signButton.disabled = value;
    signButton.setAttribute("aria-busy", String(value));
    buttonLabel.textContent = value ? "Waiting for token…" : "Sign with token";
  }

  function addMeta(term, value) {
    if (!value) return;
    const dt = document.createElement("dt");
    dt.textContent = term;
    const dd = document.createElement("dd");
    dd.textContent = value;
    certMeta.append(dt, dd);
  }

  function renderResult(data) {
    currentResult = data;
    verifiedBadge.textContent = data.verified ? "Verified locally" : "Not verified";
    resultStatement.textContent = data.statement;
    resultDigest.textContent = data.statement_sha256;
    resultSignature.value = data.signature_base64;
    resultCert.textContent = data.certificate.pem;

    certMeta.replaceChildren();
    addMeta("Subject", data.certificate.subject);
    addMeta("Issuer", data.certificate.issuer);
    addMeta("Serial", data.certificate.serial);
    addMeta("Valid from", data.certificate.not_before);
    addMeta("Valid to", data.certificate.not_after);
    addMeta("SHA-256", data.certificate.sha256_fingerprint);

    mechanismLine.textContent =
      `${data.mechanism} · ${data.signature_bytes}-byte signature · ${data.elapsed_ms} ms`;

    resultCard.hidden = false;
    resultCard.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  function downloadBlob(filename, blob) {
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function flashButton(button, text) {
    const original = button.textContent;
    button.textContent = text;
    button.disabled = true;
    setTimeout(() => {
      button.textContent = original;
      button.disabled = false;
    }, 1200);
  }

  async function loadInfo() {
    try {
      const response = await fetch("/api/info", { cache: "no-store" });
      const info = await response.json();
      if (!response.ok || !info.ok) throw new Error("info request failed");

      maxChars = info.max_statement_chars || 200;
      statementInput.maxLength = maxChars;
      updateCounter();

      tokenLine.replaceChildren();
      const token = document.createElement("span");
      token.textContent = `Token: ${info.token_label}`;
      const dot = document.createElement("span");
      dot.textContent = "·";
      dot.className = "dot";
      const key = document.createElement("code");
      key.textContent = `key ${info.key_id.slice(0, 14)}…`;
      const dot2 = document.createElement("span");
      dot2.textContent = "·";
      dot2.className = "dot";
      const mechanism = document.createElement("span");
      mechanism.textContent = info.mechanism;
      tokenLine.append(token, dot, key, dot2, mechanism);
    } catch {
      tokenLine.textContent = "Token configuration unavailable — is the server running?";
    }
  }

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (busy) return;

    const statement = statementInput.value;
    const pin = pinInput.value;

    if (!statement.trim()) {
      setStatus("Write a statement before signing.", "error");
      statementInput.focus();
      return;
    }
    if (statement.length > maxChars) {
      setStatus(`Statement must be at most ${maxChars} characters.`, "error");
      return;
    }
    if (!pin) {
      setStatus("Enter the token user PIN.", "error");
      pinInput.focus();
      return;
    }

    setBusy(true);
    setStatus("Opening the token and waiting for it to sign…", "info");
    resultCard.hidden = true;

    try {
      const response = await fetch("/api/sign", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ statement, pin }),
      });

      let data = {};
      try {
        data = await response.json();
      } catch {
        // Keep the status text fallback below.
      }

      if (!response.ok || !data.ok) {
        throw new Error(data.error || `Signing failed (HTTP ${response.status}).`);
      }

      pinInput.value = "";
      setStatus("");
      renderResult(data);
    } catch (error) {
      const message = error instanceof Error ? error.message : "Signing failed.";
      setStatus(message, "error");
    } finally {
      setBusy(false);
    }
  });

  statementInput.addEventListener("input", updateCounter);

  statementInput.addEventListener("keydown", (event) => {
    if ((event.ctrlKey || event.metaKey) && event.key === "Enter") {
      event.preventDefault();
      form.requestSubmit();
    }
  });

  sampleButton.addEventListener("click", () => {
    statementInput.value =
      "I approve this test statement. It is signed by a non-exportable private key stored on my HYP2003 token.";
    updateCounter();
    statementInput.focus();
  });

  togglePinButton.addEventListener("click", () => {
    const showing = pinInput.type === "text";
    pinInput.type = showing ? "password" : "text";
    togglePinButton.textContent = showing ? "Show" : "Hide";
    togglePinButton.setAttribute("aria-label", showing ? "Show PIN" : "Hide PIN");
  });

  copySignatureButton.addEventListener("click", async () => {
    if (!currentResult) return;
    try {
      await navigator.clipboard.writeText(currentResult.signature_base64);
      flashButton(copySignatureButton, "Copied");
    } catch {
      resultSignature.select();
      document.execCommand("copy");
      flashButton(copySignatureButton, "Copied");
    }
  });

  downloadSignatureButton.addEventListener("click", () => {
    if (!currentResult) return;
    const binary = atob(currentResult.signature_base64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    downloadBlob("statement.sig", new Blob([bytes], { type: "application/octet-stream" }));
  });

  downloadCertButton.addEventListener("click", () => {
    if (!currentResult) return;
    downloadBlob(
      "certificate.pem",
      new Blob([currentResult.certificate.pem], { type: "application/x-pem-file" }),
    );
  });

  downloadJsonButton.addEventListener("click", () => {
    if (!currentResult) return;
    downloadBlob(
      "signature-result.json",
      new Blob([JSON.stringify(currentResult, null, 2)], { type: "application/json" }),
    );
  });

  updateCounter();
  loadInfo();
})();
