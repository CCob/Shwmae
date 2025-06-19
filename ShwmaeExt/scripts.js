const elements = {
  form: document.getElementById("options"),
  server: document.getElementById("server"),
  save: document.getElementById("save-button"),
  refresh: document.getElementById("refresh-button"),
  connection: document.getElementById("connection-state"),
  connectionLabel: document.getElementById("connection-label"),
  listenerMessage: document.getElementById("listener-message"),
  rpCount: document.getElementById("rp-count"),
  rpStatus: document.getElementById("rp-status"),
  rpHolder: document.getElementById("rp-holder")
};

function sendMessage(message) {
  return chrome.runtime.sendMessage(message).then((response) => {
    if (!response?.ok) {
      throw new Error(response?.error || "The Shwmae extension did not respond.");
    }
    return response;
  });
}

function setConnection(state, label) {
  elements.connection.className = `status-pill status-${state}`;
  elements.connectionLabel.textContent = label;
}

function setStatus(title, detail) {
  elements.rpStatus.replaceChildren();

  const icon = document.createElement("div");
  icon.className = "empty-icon";
  icon.setAttribute("aria-hidden", "true");
  icon.textContent = "\uE928";

  const heading = document.createElement("strong");
  heading.textContent = title;

  const message = document.createElement("span");
  message.textContent = detail;

  elements.rpStatus.append(icon, heading, message);
  elements.rpStatus.hidden = false;
}

function uniqueRelyingParties(credentials) {
  const unique = new Map();
  for (const credential of credentials || []) {
    const rpId = String(credential?.rpId || "").trim();
    if (rpId) {
      unique.set(rpId.toLowerCase(), rpId);
    }
  }
  return Array.from(unique.values()).sort((left, right) => left.localeCompare(right));
}

function relyingPartyUrl(rpId) {
  try {
    const url = new URL(`https://${rpId}`);
    return url.hostname.toLowerCase() === rpId.toLowerCase() ? url.href : null;
  } catch {
    return null;
  }
}

function renderRelyingParties(rpIds) {
  elements.rpHolder.replaceChildren();
  elements.rpCount.textContent = String(rpIds.length);

  if (rpIds.length === 0) {
    setStatus("No relying parties found", "The listener did not report any enrolled passkeys.");
    return;
  }

  elements.rpStatus.hidden = true;

  for (const rpId of rpIds) {
    const href = relyingPartyUrl(rpId);
    const item = href ? document.createElement("a") : document.createElement("div");
    item.className = "rp-item";

    if (href) {
      item.href = href;
      item.target = "_blank";
      item.rel = "noopener noreferrer";
      item.title = `Open ${rpId}`;
    }

    const icon = document.createElement("span");
    icon.className = "rp-icon";
    icon.setAttribute("aria-hidden", "true");
    icon.textContent = "\uE774";

    const name = document.createElement("span");
    name.className = "rp-name";
    name.textContent = rpId;

    const arrow = document.createElement("span");
    arrow.className = "rp-arrow";
    arrow.setAttribute("aria-hidden", "true");
    arrow.textContent = href ? "\u2197" : "";

    item.append(icon, name, arrow);
    elements.rpHolder.appendChild(item);
  }
}

async function refreshRelyingParties() {
  setConnection("connecting", "Connecting");
  elements.refresh.disabled = true;
  elements.listenerMessage.textContent = "Contacting the Shwmae listener…";

  try {
    const response = await sendMessage({ type: "listCredentials" });
    renderRelyingParties(uniqueRelyingParties(response.credentials));
    setConnection("online", "Connected");
    elements.listenerMessage.textContent = "Connected. Relying parties are discovered automatically.";
  } catch (error) {
    elements.rpHolder.replaceChildren();
    elements.rpCount.textContent = "0";
    setConnection("offline", "Unavailable");
    elements.listenerMessage.textContent = error.message;
    setStatus("Listener unavailable", "Check the listener URL and that Shwmae webauthn mode is running.");
  } finally {
    elements.refresh.disabled = false;
  }
}

elements.form.addEventListener("submit", async (event) => {
  event.preventDefault();
  elements.save.disabled = true;

  try {
    const response = await sendMessage({ type: "save", value: elements.server.value });
    elements.server.value = response.server;
    await refreshRelyingParties();
  } catch (error) {
    setConnection("offline", "Invalid URL");
    elements.listenerMessage.textContent = error.message;
  } finally {
    elements.save.disabled = false;
  }
});

elements.refresh.addEventListener("click", refreshRelyingParties);

document.addEventListener("DOMContentLoaded", async () => {
  try {
    const response = await sendMessage({ type: "load" });
    elements.server.value = response.server || "";
    if (response.server) {
      await refreshRelyingParties();
    }
  } catch (error) {
    setConnection("offline", "Unavailable");
    elements.listenerMessage.textContent = error.message;
  }
});
