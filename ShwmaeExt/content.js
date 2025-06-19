const SHWMAE_PAGE_REQUEST = "shwmae-page-request";
const SHWMAE_EXTENSION_RESPONSE = "shwmae-extension-response";

window.addEventListener("message", async (event) => {
  if (event.source !== window || event.data?.source !== SHWMAE_PAGE_REQUEST) {
    return;
  }

  const { requestId, message } = event.data;
  if (typeof requestId !== "string" || !message || typeof message.type !== "string") {
    return;
  }

  let response;
  try {
    response = await chrome.runtime.sendMessage(message);
  } catch (error) {
    response = { ok: false, error: error.message || String(error) };
  }

  window.postMessage({
    source: SHWMAE_EXTENSION_RESPONSE,
    requestId,
    response
  }, "*");
});

function injectScript(src) {
  const script = document.createElement("script");
  script.src = chrome.runtime.getURL(src);
  script.dataset.shwmaeExtensionBase = chrome.runtime.getURL("");
  script.onload = () => script.remove();
  (document.head || document.documentElement).appendChild(script);
}

if (document.contentType === "text/html") {
  injectScript("webauthn-inject.js");
}
