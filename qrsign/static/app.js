/* qrsign browser UI
 *
 * The PIN is deliberately kept only in the input element and in local
 * variables for the duration of a request. It is never written to storage,
 * the URL, the console, or any log.
 */

const state = {
  slots: [],
  dongles: [],
  objects: null,
  curves: [],
  lastSignature: null,
  refreshing: false,
};

const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));

function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, (character) => {
    switch (character) {
      case "&":
        return "&amp;";
      case "<":
        return "&lt;";
      case ">":
        return "&gt;";
      case '"':
        return "&quot;";
      case "'":
        return "&#39;";
      default:
        return character;
    }
  });
}

function text(value, fallback = "—") {
  if (value === null || value === undefined || value === "") {
    return fallback;
  }
  return String(value);
}

function tag(value, kind = "") {
  return `<span class="tag ${kind}">${esc(value)}</span>`;
}

function detail(label, value) {
  return `<div class="detail"><span class="detail-label">${esc(label)}</span>` +
    `<span class="detail-value">${esc(text(value))}</span></div>`;
}

async function api(path, { method = "GET", body } = {}) {
  const options = {
    method,
    headers: { Accept: "application/json" },
  };
  if (body !== undefined) {
    options.headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(body);
  }

  const response = await fetch(path, options);
  const raw = await response.text();
  let payload = {};
  if (raw) {
    try {
      payload = JSON.parse(raw);
    } catch {
      payload = {};
    }
  }

  if (!response.ok || payload.ok === false) {
    const error = new Error(payload.error || `Request failed (HTTP ${response.status})`);
    error.status = response.status;
    error.payload = payload;
    throw error;
  }
  return payload;
}

function toast(title, message = "", kind = "info", timeout = 5200) {
  const region = $("#toast-region");
  const node = document.createElement("div");
  node.className = `toast ${kind}`;
  const heading = document.createElement("strong");
  heading.textContent = title;
  node.appendChild(heading);
  if (message) {
    const paragraph = document.createElement("p");
    paragraph.textContent = message;
    node.appendChild(paragraph);
  }
  region.appendChild(node);

  if (timeout > 0) {
    window.setTimeout(() => {
      node.style.opacity = "0";
      node.style.transform = "translateY(8px)";
      node.style.transition = "opacity 180ms ease, transform 180ms ease";
      window.setTimeout(() => node.remove(), 220);
    }, timeout);
  }
}

function errorToast(error) {
  const payload = error.payload || {};
  toast(
    payload.code ? payload.code.replace(/_/g, " ") : "Request failed",
    payload.hint || payload.error || error.message,
    "error",
    9000,
  );
}

function errorMarkup(error) {
  const payload = error.payload || {};
  const message = payload.error || error.message || "Request failed";
  const hint = payload.hint || "";
  const details = payload.details || "";
  const code = payload.code || "";

  let html = `<strong>${esc(message)}</strong>`;
  if (code) {
    html += `<div class="error-code">${esc(code)}</div>`;
  }
  if (hint) {
    html += `<p>${esc(hint)}</p>`;
  }
  if (details) {
    html += `<details class="error-details"><summary>Technical details</summary>` +
      `<pre>${esc(details)}</pre></details>`;
  }
  return html;
}

function inlineErrorHost(form) {
  let host = form.querySelector(".form-error");
  if (!host) {
    host = document.createElement("div");
    host.className = "inline-result form-error";
    host.hidden = true;
    form.appendChild(host);
  }
  return host;
}

function hideInlineError(form) {
  const host = form.querySelector(".form-error");
  if (host) {
    host.hidden = true;
    host.innerHTML = "";
  }
}

function showInlineError(form, error) {
  const host = inlineErrorHost(form);
  host.innerHTML = errorMarkup(error);
  host.hidden = false;
}

async function withBusy(button, busyText, operation) {
  if (!button) {
    return operation();
  }
  const original = button.textContent;
  button.disabled = true;
  button.textContent = busyText;
  try {
    return await operation();
  } finally {
    button.textContent = original;
    button.disabled = false;
    if (button.id === "init-button") {
      syncInitButton();
    }
  }
}

function setModulePill(loaded, message = "") {
  const pill = $("#module-pill");
  pill.classList.remove("neutral", "online", "offline");
  if (loaded) {
    pill.classList.add("online");
    pill.textContent = "Module loaded";
  } else {
    pill.classList.add("offline");
    pill.textContent = "Module unavailable";
  }
  pill.title = message || "";
}

function currentSlot() {
  const value = $("#slot-select").value;
  if (value === "") {
    return null;
  }
  const slot = Number(value);
  return Number.isFinite(slot) ? slot : null;
}

function currentPin() {
  return $("#pin-input").value;
}

function requirePin() {
  const pin = currentPin();
  if (!pin) {
    toast("PIN required", "Enter the token user PIN in the toolbar.", "error");
    $("#pin-input").focus();
    return null;
  }
  return pin;
}

function requireSlot() {
  const slot = currentSlot();
  if (slot === null) {
    toast("No slot selected", "Insert the dongle and click Refresh.", "error");
  }
  return slot;
}

function switchTab(name) {
  $$(".tab").forEach((tab) => {
    const active = tab.dataset.tab === name;
    tab.classList.toggle("active", active);
    tab.setAttribute("aria-selected", String(active));
  });
  $$(".tab-panel").forEach((panel) => {
    panel.classList.toggle("active", panel.id === `panel-${name}`);
  });
}

function setSignKeyId(id, switchToSign = true) {
  if (!id) {
    return;
  }
  const form = $("#sign-form");
  form.elements.key_id.value = id;
  if (switchToSign) {
    switchTab("sign");
    window.setTimeout(() => form.elements.message.focus(), 80);
  }
  toast("Signing key selected", `CKA_ID ${id}`, "success", 2400);
}

async function copyText(value, label = "Copied to clipboard") {
  if (!value) {
    toast("Nothing to copy", "", "error");
    return;
  }

  if (navigator.clipboard && navigator.clipboard.writeText) {
    try {
      await navigator.clipboard.writeText(value);
      toast(label, "", "success", 2200);
      return;
    } catch {
      /* fall through to the textarea fallback */
    }
  }

  const area = document.createElement("textarea");
  area.value = value;
  area.style.position = "fixed";
  area.style.opacity = "0";
  document.body.appendChild(area);
  area.select();
  let copied = false;
  try {
    copied = document.execCommand("copy");
  } catch {
    copied = false;
  }
  area.remove();
  if (copied) {
    toast(label, "", "success", 2200);
  } else {
    toast("Copy failed", "Select the text and copy it manually.", "error");
  }
}

function safeFilename(id, index, extension) {
  const token = (id || `certificate-${index}`)
    .replace(/[^a-zA-Z0-9._-]+/g, "")
    .replace(/^_+|_+$/g, "");
  return `${token || `object-${index}`}.${extension}`;
}

function downloadText(value, filename, mime = "application/x-pem-file") {
  const blob = new Blob([value], { type: mime });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function downloadBase64(value, filename, mime = "application/octet-stream") {
  try {
    const binary = atob(value);
    const bytes = new Uint8Array(binary.length);
    for (let index = 0; index < binary.length; index += 1) {
      bytes[index] = binary.charCodeAt(index);
    }
    const blob = new Blob([bytes], { type: mime });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = filename;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch {
    toast("Download failed", "The server returned invalid base64 data.", "error");
  }
}

/* ------------------------------------------------------------------ */
/* Device and slot rendering                                           */
/* ------------------------------------------------------------------ */

function renderUsb(dongles) {
  const list = $("#usb-list");
  $("#usb-count").textContent = String(dongles.length);

  if (!dongles.length) {
    list.innerHTML = `
      <div class="empty-state small">
        <p>No Feitian USB device found.</p>
        <p class="device-meta">Expected vendor ID 096e, ePass2003 product ID 080a.</p>
      </div>`;
    return;
  }

  list.innerHTML = dongles.map((dongle) => {
    const name = dongle.product || dongle.manufacturer || "Feitian USB device";
    const bits = [];
    if (dongle.vendor_id || dongle.product_id) {
      bits.push(`${text(dongle.vendor_id, "????")}:${text(dongle.product_id, "????")}`);
    }
    if (dongle.serial) {
      bits.push(`serial ${dongle.serial}`);
    }
    if (dongle.bus && dongle.device) {
      bits.push(`bus ${dongle.bus} device ${dongle.device}`);
    }

    const notes = [];
    if (!dongle.supported) {
      notes.push("USB ID is not the expected ePass2003 096e:080a.");
    }
    if (dongle.device_node && !dongle.device_node_exists) {
      notes.push(`Device node ${dongle.device_node} is missing.`);
    }

    return `
      <div class="device">
        <div class="device-name">
          <span class="dot ${dongle.supported ? "ok" : "bad"}"></span>
          <span>${esc(name)}</span>
          ${dongle.supported ? tag("supported", "success") : tag("unexpected ID", "warning")}
        </div>
        <div class="device-meta">${bits.map((bit) => `<span>${esc(bit)}</span>`).join("")}</div>
        <div class="device-meta">${esc(dongle.device_node || "no /dev/bus/usb node")}</div>
        ${notes.map((note) => `<div class="device-note">${esc(note)}</div>`).join("")}
      </div>`;
  }).join("");
}

function renderSlots(slots) {
  const list = $("#slot-list");
  const selected = currentSlot();
  $("#slot-count").textContent = String(slots.length);

  if (!slots.length) {
    list.innerHTML = `
      <div class="empty-state small">
        <p>No PKCS#11 slots reported.</p>
        <p class="device-meta">The vendor module is loaded but sees no token slot.</p>
      </div>`;
    return;
  }

  list.innerHTML = slots.map((slot) => {
    const token = slot.token;
    const isSelected = selected !== null && selected === slot.slot_id;
    const label = token ? token.label || "unlabeled token" : "no token";

    const bits = [];
    if (token) {
      if (token.model) bits.push(token.model);
      if (token.serial) bits.push(`serial ${token.serial}`);
      if (token.manufacturer) bits.push(token.manufacturer);
    }

    const flags = token && Array.isArray(token.flags) ? token.flags : [];
    const mechanisms = Array.isArray(slot.mechanisms) ? slot.mechanisms : [];
    const ecTag = slot.ec_keygen_supported
      ? tag("EC keygen advertised", "success")
      : tag("RSA only", "warning");

    return `
      <div class="device ${isSelected ? "selected" : ""}">
        <div class="device-name">
          <span class="dot ${token ? "ok" : "bad"}"></span>
          <span>Slot ${esc(slot.slot_id)} · ${esc(label)}</span>
          ${isSelected ? tag("selected") : ""}
        </div>
        <div class="device-meta">
          <span>${esc(slot.slot_description || "slot")}</span>
          ${bits.map((bit) => `<span>${esc(bit)}</span>`).join("")}
        </div>
        <div class="flag-list">
          ${ecTag}
          ${token ? `<span class="flag">PIN ${esc(token.min_pin_length)}–${esc(token.max_pin_length)} chars</span>` : ""}
          <span class="flag">${mechanisms.length} mechanisms</span>
        </div>
        ${flags.length ? `<div class="flag-list">${flags.map((flag) => `<span class="flag">${esc(flag)}</span>`).join("")}</div>` : ""}
        ${slot.token_error ? `<div class="notice error">${esc(slot.token_error)}</div>` : ""}
        ${mechanisms.length ? `
          <details class="mechanism-details">
            <summary>Show mechanisms</summary>
            <div class="flag-list">${mechanisms.map((mechanism) => `<span class="flag">${esc(mechanism)}</span>`).join("")}</div>
          </details>` : ""}
      </div>`;
  }).join("");
}

function populateSlotOptions(slots) {
  const select = $("#slot-select");
  const previous = select.value;

  select.innerHTML = "";
  if (!slots.length) {
    const option = document.createElement("option");
    option.value = "";
    option.textContent = "No slots";
    select.appendChild(option);
    select.disabled = true;
    return;
  }

  select.disabled = false;
  slots.forEach((slot) => {
    const option = document.createElement("option");
    option.value = String(slot.slot_id);
    const tokenLabel = slot.token && slot.token.label ? slot.token.label : "no token";
    option.textContent = `Slot ${slot.slot_id} · ${tokenLabel}`;
    select.appendChild(option);
  });

  if (slots.some((slot) => String(slot.slot_id) === previous)) {
    select.value = previous;
  } else {
    const withToken = slots.find((slot) => slot.token_present && slot.token) || slots[0];
    select.value = String(withToken.slot_id);
  }
}

/* ------------------------------------------------------------------ */
/* Object rendering                                                    */
/* ------------------------------------------------------------------ */

function renderCertificates(certificates) {
  const list = $("#cert-list");
  $("#cert-count").textContent = String(certificates.length);

  if (!certificates.length) {
    list.innerHTML = `
      <div class="empty-state">
        <div class="empty-icon" aria-hidden="true">▤</div>
        <p>No certificates are stored on this token.</p>
        <button class="btn secondary load-trigger" type="button">Reload token</button>
      </div>`;
    return;
  }

  list.innerHTML = certificates.map((entry, index) => {
    const certificate = entry.certificate;
    const id = entry.id_hex;

    if (!certificate) {
      return `
        <article class="cert-card">
          <div class="cert-top">
            <div>
              <div class="cert-subject">${esc(entry.label || "Unreadable certificate")}</div>
              <div class="cert-label">CKA_ID ${esc(text(id))}</div>
            </div>
            ${tag("parse error", "danger")}
          </div>
          <div class="notice error">${esc(entry.parse_error || "The certificate could not be parsed.")}</div>
        </article>`;
    }

    const subject = certificate.subject_cn || certificate.subject || "Certificate";
    const privateKeysListed = Boolean(state.objects && state.objects.pin_used);
    const badges = [];
    badges.push(entry.has_private_key
      ? tag("private key matches", "success")
      : tag(privateKeysListed ? "no matching private key" : "private key not checked", "warning"));
    badges.push(certificate.expired ? tag("expired", "danger") : tag("valid", "success"));
    if (certificate.self_signed) {
      badges.push(tag("self-signed"));
    }

    const pemId = `pem-${index}`;
    const keyLabel = entry.private_key_label
      ? ` · key ${entry.private_key_label}`
      : "";

    return `
      <article class="cert-card">
        <div class="cert-top">
          <div>
            <div class="cert-subject">${esc(subject)}</div>
            <div class="cert-label">${esc(entry.label || "Unlabeled certificate")}${esc(keyLabel)}</div>
          </div>
          <div class="cert-badges">${badges.join("")}</div>
        </div>
        <div class="cert-details">
          ${detail("CKA_ID", id)}
          ${detail("Key", `${text(certificate.key_algorithm)}${certificate.key_bits ? ` ${certificate.key_bits}` : ""}`)}
          ${detail("Signature", certificate.signature_algorithm)}
          ${detail("Serial", certificate.serial)}
          ${detail("Not before", certificate.not_before)}
          ${detail("Not after", certificate.not_after)}
          ${detail("SHA-256", certificate.sha256_fingerprint)}
          ${detail("Issuer", certificate.issuer)}
        </div>
        <div class="cert-actions">
          <button class="btn ghost small" type="button" data-action="toggle-pem" data-index="${index}">Show PEM</button>
          <button class="btn ghost small" type="button" data-action="copy-pem" data-index="${index}">Copy PEM</button>
          <button class="btn ghost small" type="button" data-action="download-pem" data-index="${index}">Download PEM</button>
          <button class="btn ghost small" type="button" data-action="download-der" data-index="${index}">Download DER</button>
          ${id ? `<button class="btn secondary small" type="button" data-action="use-key" data-index="${index}">${entry.has_private_key && state.objects && state.objects.pin_used ? "Use for signing" : "Use CKA_ID"}</button>` : ""}
        </div>
        <pre class="pem-box" id="${pemId}" hidden>${esc(certificate.pem)}</pre>
      </article>`;
  }).join("");
}

function renderKeyCard(key, index, kind) {
  const isPrivate = kind === "private";
  const name = key.label || (isPrivate ? "Unlabeled private key" : "Unlabeled public key");
  const type = text(key.key_type);
  const bits = key.key_bits ? ` ${key.key_bits}` : "";
  const access = Array.isArray(key.access) ? key.access : [];
  const usage = Array.isArray(key.usage) ? key.usage : [];
  const extractable = access.includes("extractable") && !access.includes("not extractable");
  const extractableTag = isPrivate
    ? (extractable ? tag("extractable", "warning") : tag("non-exportable", "success"))
    : tag("public", "success");

  return `
    <article class="key-card">
      <div class="key-top">
        <div>
          <div class="key-title-row">
            <span class="key-class">${isPrivate ? "CKO_PRIVATE_KEY" : "CKO_PUBLIC_KEY"}</span>
            ${extractableTag}
          </div>
          <div class="key-name">${esc(name)}</div>
          <div class="key-label">CKA_ID ${esc(text(key.id_hex))}</div>
        </div>
        <div class="key-badges">
          ${tag(`${type}${bits}`)}
        </div>
      </div>
      <div class="chips">
        ${usage.map((entry) => `<span class="chip">${esc(entry)}</span>`).join("")}
        ${access.map((entry) => `<span class="chip access">${esc(entry)}</span>`).join("")}
      </div>
      <div class="key-actions">
        ${isPrivate ? `<button class="btn secondary small" type="button" data-key-action="use-sign" data-kind="${kind}" data-index="${index}">Use for signing</button>` : ""}
        ${key.id_hex ? `<button class="btn ghost small" type="button" data-key-action="copy-id" data-kind="${kind}" data-index="${index}">Copy CKA_ID</button>` : ""}
      </div>
    </article>`;
}

function renderKeySection(title, keys, kind) {
  if (!keys.length) {
    return "";
  }
  return `
    <div class="key-section">
      <div class="card-title">
        <span class="eyebrow">${esc(title)}</span>
        <span class="count">${keys.length}</span>
      </div>
      <div class="key-grid">
        ${keys.map((key, index) => renderKeyCard(key, index, kind)).join("")}
      </div>
    </div>`;
}

function renderKeys(data) {
  const inventory = $("#key-inventory");
  const total = data.public_keys.length + data.private_keys.length;
  $("#key-count").textContent = String(total);

  if (!total) {
    inventory.innerHTML = `
      <div class="empty-state small">
        <p>No keys are visible.</p>
        <p class="device-meta">${data.pin_used ? "The token has no keys, or none match the current login." : "Enter the user PIN and click Load token to include private keys."}</p>
      </div>`;
    return;
  }

  inventory.innerHTML = [
    renderKeySection("Private keys", data.private_keys, "private"),
    renderKeySection("Public keys", data.public_keys, "public"),
  ].join("");
}

function renderObjects(data) {
  state.objects = data;

  const total = data.certificates.length + data.public_keys.length + data.private_keys.length;
  $("#cert-total").textContent = String(data.certificates.length);
  $("#pubkey-total").textContent = String(data.public_keys.length);
  $("#privkey-total").textContent = String(data.private_keys.length);
  $("#object-count").textContent = String(total);
  $("#cert-count").textContent = String(data.certificates.length);
  $("#key-count").textContent = String(data.public_keys.length + data.private_keys.length);

  renderCertificates(data.certificates);
  renderKeys(data);

  const note = $("#inventory-note");
  note.className = "notice subtle";
  const warnings = Array.isArray(data.warnings) ? data.warnings : [];
  if (warnings.length) {
    note.className = "notice warn";
    note.innerHTML = `<strong>Token warnings</strong><br>${warnings.map(esc).join("<br>")}`;
  } else if (!data.pin_used) {
    note.className = "notice warn";
    note.innerHTML = "Public objects loaded without a PIN. Enter the user PIN and click Load token to include private keys.";
  } else {
    note.innerHTML = `Loaded from <span class="mono">${esc(data.token_label || `slot ${data.slot_id}`)}</span> with a user login.`;
  }
}

function showInventoryError(error) {
  const note = $("#inventory-note");
  note.className = "notice error";
  note.innerHTML = errorMarkup(error);
}

async function loadObjects({ silent = false } = {}) {
  const slot = currentSlot();
  if (slot === null) {
    return;
  }

  const button = $("#load-button");
  const pin = currentPin();
  button.disabled = true;
  button.textContent = "Loading…";

  try {
    const body = {};
    if (pin) {
      body.pin = pin;
    }
    const data = await api(`/api/slots/${slot}/objects`, { method: "POST", body });
    renderObjects(data);
    if (!silent) {
      toast(
        "Token loaded",
        `${data.certificates.length} certificate(s), ${data.public_keys.length} public key(s), ${data.private_keys.length} private key(s).`,
        "success",
        3000,
      );
    }
  } catch (error) {
    showInventoryError(error);
    if (!silent) {
      errorToast(error);
    }
  } finally {
    button.textContent = "Load token";
    button.disabled = false;
  }
}

/* ------------------------------------------------------------------ */
/* Device refresh                                                      */
/* ------------------------------------------------------------------ */

async function refreshDevices({ autoLoad = true } = {}) {
  if (state.refreshing) {
    return;
  }
  state.refreshing = true;

  const button = $("#refresh-button");
  const original = button.innerHTML;
  button.disabled = true;
  button.textContent = "Refreshing…";

  try {
    const data = await api("/api/devices");
    state.slots = Array.isArray(data.slots) ? data.slots : [];
    state.dongles = Array.isArray(data.usb_dongles) ? data.usb_dongles : [];

    setModulePill(Boolean(data.module_loaded), data.module_error || data.module_path || "");
    renderUsb(state.dongles);
    populateSlotOptions(state.slots);
    renderSlots(state.slots);

    if (autoLoad && currentSlot() !== null) {
      await loadObjects({ silent: true });
    }
  } catch (error) {
    setModulePill(false, error.message);
    errorToast(error);
    $("#usb-list").innerHTML = `<div class="notice error">Could not read device information.</div>`;
    $("#slot-list").innerHTML = `<div class="notice error">${esc(error.message)}</div>`;
    $("#usb-count").textContent = "0";
    $("#slot-count").textContent = "0";
  } finally {
    button.innerHTML = original;
    button.disabled = false;
    state.refreshing = false;
  }
}

/* ------------------------------------------------------------------ */
/* Curves                                                              */
/* ------------------------------------------------------------------ */

async function loadCurves() {
  try {
    const data = await api("/api/curves");
    state.curves = Array.isArray(data.curves) ? data.curves : [];
    const select = $("#curve-select");
    if (!state.curves.length) {
      return;
    }
    const current = select.value;
    select.innerHTML = state.curves.map((curve) =>
      `<option value="${esc(curve.name)}">${esc(curve.name)} · ${esc(curve.bits)} bit · ${esc(curve.oid)}</option>`
    ).join("");
    if (state.curves.some((curve) => curve.name === current)) {
      select.value = current;
    }
  } catch {
    /* The built-in P-256 option is enough if this endpoint is unavailable. */
  }
}

/* ------------------------------------------------------------------ */
/* Forms                                                               */
/* ------------------------------------------------------------------ */

async function submitRsaForm(event) {
  event.preventDefault();
  const form = event.currentTarget;
  const pin = requirePin();
  const slot = requireSlot();
  if (!pin || slot === null) {
    return;
  }

  hideInlineError(form);
  const values = new FormData(form);
  const button = form.querySelector('button[type="submit"]');
  const body = {
    pin,
    label: String(values.get("label") || "").trim(),
    key_bits: Number(values.get("key_bits") || 2048),
  };
  const id = String(values.get("id") || "").trim();
  if (id) {
    body.id = id;
  }

  await withBusy(button, "Generating…", async () => {
    try {
      const result = await api(`/api/slots/${slot}/keys/rsa`, { method: "POST", body });
      toast(
        "RSA keypair generated",
        `${result.key_type}-${result.key_bits || body.key_bits} · CKA_ID ${result.id_hex}`,
        "success",
        5000,
      );
      form.elements.id.value = "";
      setSignKeyId(result.id_hex, false);
      await loadObjects({ silent: true });
    } catch (error) {
      showInlineError(form, error);
      errorToast(error);
    }
  });
}

async function submitEcForm(event) {
  event.preventDefault();
  const form = event.currentTarget;
  const pin = requirePin();
  const slot = requireSlot();
  if (!pin || slot === null) {
    return;
  }

  hideInlineError(form);
  const values = new FormData(form);
  const button = form.querySelector('button[type="submit"]');
  const body = {
    pin,
    label: String(values.get("label") || "").trim(),
    curve: String(values.get("curve") || ""),
    force: values.get("force") === "on",
  };
  const id = String(values.get("id") || "").trim();
  if (id) {
    body.id = id;
  }

  await withBusy(button, "Attempting…", async () => {
    try {
      const result = await api(`/api/slots/${slot}/keys/ec`, { method: "POST", body });
      toast(
        "EC keypair generated",
        `${result.key_type}-${result.key_bits || "?"} · CKA_ID ${result.id_hex}`,
        "success",
        5000,
      );
      form.elements.id.value = "";
      setSignKeyId(result.id_hex, false);
      await loadObjects({ silent: true });
    } catch (error) {
      showInlineError(form, error);
    }
  });
}

async function submitCertificateImport(event) {
  event.preventDefault();
  const form = event.currentTarget;
  const pin = requirePin();
  const slot = requireSlot();
  if (!pin || slot === null) {
    return;
  }

  hideInlineError(form);
  const values = new FormData(form);
  const button = form.querySelector('button[type="submit"]');
  const body = {
    pin,
    label: String(values.get("label") || "").trim(),
    certificate: String(values.get("certificate") || ""),
    format: String(values.get("format") || "auto"),
    replace: values.get("replace") === "on",
  };
  const id = String(values.get("id") || "").trim();
  if (id) {
    body.id = id;
  }

  await withBusy(button, "Importing…", async () => {
    try {
      const result = await api(`/api/slots/${slot}/certificates/import`, {
        method: "POST",
        body,
      });
      toast(
        "Certificate imported",
        `${result.certificate.subject_cn || result.certificate.subject || result.label} · CKA_ID ${result.id_hex}${result.replaced_existing ? ` · replaced ${result.replaced_existing}` : ""}`,
        "success",
        6000,
      );
      form.elements.certificate.value = "";
      await loadObjects({ silent: true });
    } catch (error) {
      showInlineError(form, error);
      errorToast(error);
    }
  });
}

async function probePrivateKeyImport() {
  const slot = requireSlot();
  if (slot === null) {
    return;
  }
  const button = $("#probe-key-import");
  const result = $("#key-import-result");
  result.hidden = false;
  result.innerHTML = `<span class="muted">Asking the token module…</span>`;

  await withBusy(button, "Checking…", async () => {
    try {
      await api(`/api/slots/${slot}/keys/import`, { method: "POST", body: {} });
      result.className = "inline-result";
      result.innerHTML = "The token accepted a private-key import request.";
    } catch (error) {
      result.className = "inline-result";
      result.innerHTML = errorMarkup(error);
    }
  });
}

async function submitSignForm(event) {
  event.preventDefault();
  const form = event.currentTarget;
  const pin = requirePin();
  const slot = requireSlot();
  if (!pin || slot === null) {
    return;
  }

  hideInlineError(form);
  const values = new FormData(form);
  const button = form.querySelector('button[type="submit"]');
  const body = {
    pin,
    key_id: String(values.get("key_id") || "").trim(),
    message: String(values.get("message") || ""),
    mechanism: String(values.get("mechanism") || "SHA256-RSA-PKCS"),
  };

  await withBusy(button, "Signing…", async () => {
    try {
      const result = await api(`/api/slots/${slot}/sign`, { method: "POST", body });
      state.lastSignature = result;
      renderSignResult(result);
      toast("Signature created", `${result.signature_bytes} bytes · ${result.mechanism}`, "success", 4200);
    } catch (error) {
      showInlineError(form, error);
      errorToast(error);
    }
  });
}

function renderSignResult(result) {
  const card = $("#sign-result");
  const hash = {
    "SHA1-RSA-PKCS": "sha1",
    "SHA256-RSA-PKCS": "sha256",
    "SHA384-RSA-PKCS": "sha384",
    "SHA512-RSA-PKCS": "sha512",
  }[result.mechanism] || "sha256";

  card.hidden = false;
  card.innerHTML = `
    <div class="form-head">
      <div>
        <span class="eyebrow">Signature</span>
        <h3>Signature ready</h3>
      </div>
      <div class="key-badges">
        ${tag(`${result.signature_bytes} bytes`, "success")}
        ${tag(result.mechanism)}
      </div>
    </div>
    <div class="result-grid">
      ${detail("CKA_ID", result.key_id_hex)}
      ${detail("SHA-256 of statement", result.message_sha256)}
      ${detail("OpenSSL digest", hash)}
    </div>
    <pre class="signature-output">${esc(result.signature_base64)}</pre>
    <div class="cert-actions">
      <button class="btn secondary small" type="button" data-sign-action="copy">Copy base64</button>
      <button class="btn ghost small" type="button" data-sign-action="download">Download .sig</button>
      <button class="btn ghost small" type="button" data-sign-action="copy-verify">Copy verify command</button>
    </div>
    <p class="form-note">Verify with the matching certificate's public key:
      <code>openssl x509 -in cert.pem -pubkey -noout &gt; pub.pem</code> then
      <code>openssl dgst -${hash} -verify pub.pem -signature signature.sig message.txt</code>.</p>`;
}

async function submitInitForm(event) {
  event.preventDefault();
  const form = event.currentTarget;
  const slot = requireSlot();
  if (slot === null) {
    return;
  }

  const values = new FormData(form);
  const confirm = String(values.get("confirm") || "");
  if (confirm !== "INITIALIZE") {
    toast("Confirmation required", "Type INITIALIZE exactly to enable token initialization.", "error");
    return;
  }

  const accepted = window.confirm(
    "This calls C_InitToken and erases every key, certificate, and vendor object on the token. Continue?"
  );
  if (!accepted) {
    return;
  }

  hideInlineError(form);
  const button = $("#init-button");
  const body = {
    so_pin: String(values.get("so_pin") || ""),
    user_pin: String(values.get("user_pin") || ""),
    label: String(values.get("label") || "").trim(),
    confirm,
  };

  await withBusy(button, "Initializing…", async () => {
    try {
      const result = await api(`/api/slots/${slot}/init`, { method: "POST", body });
      toast(
        "Token initialized",
        `Label ${result.label}. The new user PIN is active; all previous objects were removed.`,
        "success",
        7000,
      );
      form.reset();
      form.elements.label.value = "HYP2003";
      $("#pin-input").value = "";
      await refreshDevices({ autoLoad: true });
    } catch (error) {
      showInlineError(form, error);
      errorToast(error);
    }
  });
}

async function submitPinForm(event) {
  event.preventDefault();
  const form = event.currentTarget;
  const slot = requireSlot();
  if (slot === null) {
    return;
  }

  hideInlineError(form);
  const values = new FormData(form);
  const button = form.querySelector('button[type="submit"]');
  const body = {
    role: String(values.get("role") || "user"),
    old_pin: String(values.get("old_pin") || ""),
    new_pin: String(values.get("new_pin") || ""),
  };

  await withBusy(button, "Changing…", async () => {
    try {
      const result = await api(`/api/slots/${slot}/pin/change`, { method: "POST", body });
      toast(
        "PIN changed",
        `${result.role === "so" ? "Security-officer" : "User"} PIN updated. Enter the new PIN in the toolbar before loading private keys.`,
        "success",
        6500,
      );
      form.elements.old_pin.value = "";
      form.elements.new_pin.value = "";
      if (body.role === "user") {
        $("#pin-input").value = "";
      }
      await refreshDevices({ autoLoad: true });
    } catch (error) {
      showInlineError(form, error);
      errorToast(error);
    }
  });
}

/* ------------------------------------------------------------------ */
/* Event wiring                                                        */
/* ------------------------------------------------------------------ */

function syncInitButton() {
  const form = $("#init-form");
  const button = $("#init-button");
  const confirm = String(new FormData(form).get("confirm") || "");
  button.disabled = confirm !== "INITIALIZE";
}

function bindEvents() {
  $("#refresh-button").addEventListener("click", () => refreshDevices({ autoLoad: true }));
  $("#load-button").addEventListener("click", () => loadObjects());
  $("#forget-button").addEventListener("click", () => {
    $("#pin-input").value = "";
    $("#pin-input").focus();
    toast("PIN forgotten", "The PIN field is empty.", "success", 2200);
  });

  $("#toggle-pin").addEventListener("click", () => {
    const input = $("#pin-input");
    const showing = input.type === "text";
    input.type = showing ? "password" : "text";
    $("#toggle-pin").textContent = showing ? "show" : "hide";
    $("#toggle-pin").setAttribute("aria-label", showing ? "Show PIN" : "Hide PIN");
  });

  $("#pin-input").addEventListener("keydown", (event) => {
    if (event.key === "Enter") {
      event.preventDefault();
      loadObjects();
    }
  });

  $("#slot-select").addEventListener("change", () => {
    renderSlots(state.slots);
    loadObjects({ silent: true });
  });

  $$(".tab").forEach((tab) => {
    tab.addEventListener("click", () => switchTab(tab.dataset.tab));
  });

  document.addEventListener("click", (event) => {
    const trigger = event.target.closest(".load-trigger");
    if (trigger) {
      event.preventDefault();
      loadObjects();
    }
  });

  $("#rsa-form").addEventListener("submit", submitRsaForm);
  $("#ec-form").addEventListener("submit", submitEcForm);
  $("#cert-import-form").addEventListener("submit", submitCertificateImport);
  $("#sign-form").addEventListener("submit", submitSignForm);
  $("#init-form").addEventListener("submit", submitInitForm);
  $("#pin-form").addEventListener("submit", submitPinForm);
  $("#probe-key-import").addEventListener("click", probePrivateKeyImport);
  $("#init-form").elements.confirm.addEventListener("input", syncInitButton);

  $("#cert-list").addEventListener("click", async (event) => {
    const button = event.target.closest("button[data-action]");
    if (!button) {
      return;
    }
    const entry = state.objects && state.objects.certificates[Number(button.dataset.index)];
    if (!entry || !entry.certificate) {
      return;
    }
    const certificate = entry.certificate;
    const index = Number(button.dataset.index);

    switch (button.dataset.action) {
      case "toggle-pem": {
        const box = $(`#pem-${index}`);
        if (box) {
          box.hidden = !box.hidden;
          button.textContent = box.hidden ? "Show PEM" : "Hide PEM";
        }
        break;
      }
      case "copy-pem":
        await copyText(certificate.pem, "PEM copied");
        break;
      case "download-pem":
        downloadText(certificate.pem, safeFilename(entry.id_hex, index, "pem"));
        break;
      case "download-der":
        downloadBase64(
          certificate.der_base64,
          safeFilename(entry.id_hex, index, "der"),
          "application/pkix-cert",
        );
        break;
      case "use-key":
        setSignKeyId(entry.id_hex, Boolean(entry.has_private_key));
        break;
      default:
        break;
    }
  });

  $("#key-inventory").addEventListener("click", async (event) => {
    const button = event.target.closest("button[data-key-action]");
    if (!button || !state.objects) {
      return;
    }
    const kind = button.dataset.kind;
    const list = kind === "private" ? state.objects.private_keys : state.objects.public_keys;
    const key = list[Number(button.dataset.index)];
    if (!key) {
      return;
    }
    if (button.dataset.keyAction === "use-sign") {
      setSignKeyId(key.id_hex, true);
    } else if (button.dataset.keyAction === "copy-id") {
      await copyText(key.id_hex, "CKA_ID copied");
    }
  });

  $("#sign-result").addEventListener("click", async (event) => {
    const button = event.target.closest("button[data-sign-action]");
    if (!button || !state.lastSignature) {
      return;
    }
    const result = state.lastSignature;
    const hash = {
      "SHA1-RSA-PKCS": "sha1",
      "SHA256-RSA-PKCS": "sha256",
      "SHA384-RSA-PKCS": "sha384",
      "SHA512-RSA-PKCS": "sha512",
    }[result.mechanism] || "sha256";

    switch (button.dataset.signAction) {
      case "copy":
        await copyText(result.signature_base64, "Signature base64 copied");
        break;
      case "download":
        downloadBase64(
          result.signature_base64,
          safeFilename(`signature-${result.key_id_hex}`, 0, "sig"),
          "application/octet-stream",
        );
        break;
      case "copy-verify":
        await copyText(
          `openssl x509 -in cert.pem -pubkey -noout > pub.pem\nopenssl dgst -${hash} -verify pub.pem -signature signature.sig message.txt`,
          "Verify command copied",
        );
        break;
      default:
        break;
    }
  });
}

async function init() {
  bindEvents();
  syncInitButton();
  await loadCurves();
  await refreshDevices({ autoLoad: true });
}

document.addEventListener("DOMContentLoaded", init);
