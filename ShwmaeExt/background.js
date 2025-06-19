const state = { server: "" };

const stateReady = chrome.storage.local.get("server").then((stored) => {
  state.server = normalizeServer(stored.server || "");
});

function normalizeServer(value) {
  return String(value || "").trim().replace(/\/+$/, "");
}

function validateServer(value) {
  const server = normalizeServer(value);
  const parsed = new URL(server);

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("The listener URL must use HTTP or HTTPS.");
  }

  return server;
}

async function fetchJson(path, init) {
  await stateReady;

  if (!state.server) {
    throw new Error("Configure the Shwmae listener URL first.");
  }

  const response = await fetch(`${state.server}${path}`, init);
  if (!response.ok) {
    throw new Error(`The Shwmae listener returned HTTP ${response.status}.`);
  }

  return response.json();
}

async function handleMessage(request) {
  switch (request.type) {
    case "save": {
      const server = validateServer(request.value);
      state.server = server;
      await chrome.storage.local.set({ server });
      return { server };
    }

    case "load":
      await stateReady;
      return { server: state.server };

    case "listCredentials": {
      const credentials = await fetchJson("/shwmae/keys", { method: "GET" });
      return { credentials };
    }

    case "getCredential": {
      const assertions = await fetchJson("/shwmae/challenge", {
        method: "POST",
        body: request.value,
        headers: { "Content-Type": "application/json; charset=UTF-8" }
      });

      if (!Array.isArray(assertions) || assertions.length === 0) {
        throw new Error("The listener did not return an assertion.");
      }

      return { assertion: assertions[0] };
    }

    default:
      throw new Error(`Unknown Shwmae request type: ${request.type}`);
  }
}

function onMessage(request, sender, sendResponse) {
  handleMessage(request)
    .then((result) => sendResponse({ ok: true, ...result }))
    .catch((error) => sendResponse({ ok: false, error: error.message || String(error) }));
  return true;
}

chrome.runtime.onMessage.addListener(onMessage);
