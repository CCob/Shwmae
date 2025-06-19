const shwmaeExtensionBase = document.currentScript?.dataset.shwmaeExtensionBase || "";
const SHWMAE_PAGE_REQUEST = "shwmae-page-request";
const SHWMAE_EXTENSION_RESPONSE = "shwmae-extension-response";

const browserCredentials = {
  create: navigator.credentials.create.bind(navigator.credentials),
  get: navigator.credentials.get.bind(navigator.credentials)
};

navigator.credentials.get = getShwmaeCredential;

function bufferToBase64(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  for (let offset = 0; offset < bytes.length; offset += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000));
  }
  return btoa(binary);
}

function bufferToBase64Url(buffer) {
  return bufferToBase64(buffer)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function base64UrlDecode(value) {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64 + "=".repeat((4 - (base64.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index);
  }
  return bytes.buffer;
}

function serializeRequest(value) {
  return JSON.stringify(value, (key, item) => {
    if (item instanceof ArrayBuffer) {
      return bufferToBase64(item);
    }
    if (ArrayBuffer.isView(item)) {
      return bufferToBase64(item.buffer.slice(item.byteOffset, item.byteOffset + item.byteLength));
    }
    return item;
  });
}

async function sendShwmaeMessage(message) {
  const requestId = crypto.randomUUID();
  const response = await new Promise((resolve) => {
    function onResponse(event) {
      if (event.source !== window ||
          event.data?.source !== SHWMAE_EXTENSION_RESPONSE ||
          event.data.requestId !== requestId) {
        return;
      }

      window.removeEventListener("message", onResponse);
      resolve(event.data.response);
    }

    window.addEventListener("message", onResponse);
    window.postMessage({
      source: SHWMAE_PAGE_REQUEST,
      requestId,
      message
    }, "*");
  });

  if (!response?.ok) {
    throw new Error(response?.error || "The Shwmae extension did not respond.");
  }
  return response;
}

function matchingCredentials(credentials, publicKey) {
  const rpId = publicKey.rpId || window.location.hostname;
  const allowedIds = new Set(
    (publicKey.allowCredentials || [])
      .map((descriptor) => descriptor?.id)
      .filter((id) => id instanceof ArrayBuffer || ArrayBuffer.isView(id))
      .map((id) => {
        const buffer = id instanceof ArrayBuffer
          ? id
          : id.buffer.slice(id.byteOffset, id.byteOffset + id.byteLength);
        return bufferToBase64Url(buffer);
      })
  );

  return credentials.filter((credential) =>
    credential.rpId?.toLocaleLowerCase() === rpId.toLocaleLowerCase() &&
    (!allowedIds.size || allowedIds.has(credential.credentialId))
  );
}

function createFingerprintGlyph(className) {
  const wrapper = document.createElement("span");
  wrapper.className = className;
  wrapper.setAttribute("aria-hidden", "true");

  const glyph = document.createElement("span");
  glyph.className = "fingerprint-glyph";
  glyph.textContent = "\uE928";
  wrapper.appendChild(glyph);
  return wrapper;
}

function showCredentialPicker(rpId, credentials, signal) {
  return new Promise((resolve, reject) => {
    const previousFocus = document.activeElement;
    const host = document.createElement("div");
    host.id = `shwmae-security-${crypto.randomUUID()}`;
    host.style.position = "fixed";
    host.style.inset = "0";
    host.style.zIndex = "2147483647";

    const shadow = host.attachShadow({ mode: "closed" });
    const stylesheet = document.createElement("link");
    stylesheet.rel = "stylesheet";
    stylesheet.href = `${shwmaeExtensionBase}dialog.css`;
    shadow.appendChild(stylesheet);

    const backdrop = document.createElement("div");
    backdrop.className = "shwmae-backdrop";
    backdrop.setAttribute("role", "presentation");

    const dialog = document.createElement("section");
    dialog.className = "hello-window";
    dialog.setAttribute("role", "dialog");
    dialog.setAttribute("aria-modal", "true");
    dialog.setAttribute("aria-labelledby", `${host.id}-title`);

    const titlebar = document.createElement("header");
    titlebar.className = "hello-titlebar";
    titlebar.appendChild(createFingerprintGlyph("title-mark crossed-fingerprint"));

    const titleText = document.createElement("span");
    titleText.textContent = "Shwmae Security";
    titlebar.appendChild(titleText);

    const closeButton = document.createElement("button");
    closeButton.className = "close-button";
    closeButton.type = "button";
    closeButton.setAttribute("aria-label", "Close");
    closeButton.textContent = "\u00D7";
    titlebar.appendChild(closeButton);

    const content = document.createElement("main");
    content.className = "hello-content";

    const identity = document.createElement("div");
    identity.className = "identity";

    const heading = document.createElement("h1");
    heading.id = `${host.id}-title`;
    heading.textContent = "Making sure it\u2019s you";
    identity.appendChild(heading);

    const siteLine = document.createElement("p");
    siteLine.className = "site-line";
    siteLine.append("Sign in to ");
    const siteName = document.createElement("span");
    siteName.className = "site-name";
    siteName.textContent = rpId;
    siteLine.appendChild(siteName);
    identity.appendChild(siteLine);

    identity.appendChild(createFingerprintGlyph("hello-glyph crossed-fingerprint"));

    const instruction = document.createElement("p");
    instruction.className = "scan-instruction";
    instruction.textContent = "Don\u2019t scan your fingerprint on the reader";
    identity.appendChild(instruction);
    content.appendChild(identity);

    const choiceLabel = document.createElement("p");
    choiceLabel.className = "choice-label";
    choiceLabel.textContent = "Choose a passkey";
    content.appendChild(choiceLabel);

    const list = document.createElement("div");
    list.className = "credential-list";
    list.setAttribute("role", "group");
    list.setAttribute("aria-label", "Available passkeys");

    const rowButtons = [];
    for (const credential of credentials) {
      const row = document.createElement("button");
      row.className = "credential-row";
      row.type = "button";

      const radio = document.createElement("span");
      radio.className = "account-dot";
      radio.setAttribute("aria-hidden", "true");
      row.appendChild(radio);

      const text = document.createElement("span");
      text.className = "credential-text";

      const name = document.createElement("span");
      name.className = "credential-name";
      name.textContent = credential.username || credential.displayName || "Passkey";
      text.appendChild(name);

      if (credential.displayName && credential.displayName !== credential.username) {
        const detail = document.createElement("span");
        detail.className = "credential-meta";
        detail.textContent = credential.displayName;
        text.appendChild(detail);
      }

      row.appendChild(text);

      const chevron = document.createElement("span");
      chevron.className = "chevron";
      chevron.setAttribute("aria-hidden", "true");
      chevron.textContent = "\u203A";
      row.appendChild(chevron);

      row.addEventListener("click", () => finish(() => resolve(credential)));
      rowButtons.push(row);
      list.appendChild(row);
    }
    content.appendChild(list);

    const footer = document.createElement("footer");
    footer.className = "hello-footer";
    const cancelButton = document.createElement("button");
    cancelButton.className = "cancel-button";
    cancelButton.type = "button";
    cancelButton.textContent = "Cancel";
    footer.appendChild(cancelButton);

    dialog.append(titlebar, content, footer);
    backdrop.appendChild(dialog);
    shadow.appendChild(backdrop);
    document.documentElement.appendChild(host);

    const cancelled = () => finish(() => reject(new DOMException(
      "The operation either timed out or was not allowed.",
      "NotAllowedError"
    )));

    function onKeyDown(event) {
      if (event.key === "Escape") {
        event.preventDefault();
        cancelled();
      }
    }

    function finish(callback) {
      document.removeEventListener("keydown", onKeyDown, true);
      signal?.removeEventListener("abort", cancelled);
      host.remove();
      if (previousFocus instanceof HTMLElement) {
        previousFocus.focus({ preventScroll: true });
      }
      callback();
    }

    closeButton.addEventListener("click", cancelled);
    cancelButton.addEventListener("click", cancelled);
    document.addEventListener("keydown", onKeyDown, true);
    signal?.addEventListener("abort", cancelled, { once: true });
    rowButtons[0]?.focus();
  });
}

function convertAssertion(assertion) {
  return {
    id: assertion.id,
    rawId: base64UrlDecode(assertion.rawId),
    response: {
      authenticatorData: base64UrlDecode(assertion.result.authenticatorData),
      clientDataJSON: base64UrlDecode(assertion.result.clientDataJSON),
      signature: base64UrlDecode(assertion.result.signature),
      userHandle: base64UrlDecode(assertion.result.userHandle)
    },
    type: assertion.type,
    authenticatorAttachment: assertion.authenticatorAttachment || assertion.authenticatorAttachement || "platform",
    getClientExtensionResults() {
      return assertion.clientExtensionResults || {};
    }
  };
}

async function getShwmaeCredential(options = {}) {
  if (!options.publicKey) {
    return browserCredentials.get(options);
  }

  const publicKey = options.publicKey;
  const rpId = publicKey.rpId || window.location.hostname;
  const listed = await sendShwmaeMessage({ type: "listCredentials" });
  const candidates = matchingCredentials(listed.credentials || [], publicKey);

  if (candidates.length === 0) {
    throw new DOMException(`No Shwmae passkey is enrolled for ${rpId}.`, "NotAllowedError");
  }

  const selected = await showCredentialPicker(rpId, candidates, options.signal);
  const request = {
    origin: window.location.origin,
    options: {
      ...options,
      publicKey: { ...publicKey, rpId }
    },
    credentialId: selected.credentialId
  };
  const signed = await sendShwmaeMessage({
    type: "getCredential",
    value: serializeRequest(request)
  });

  return convertAssertion(signed.assertion);
}
