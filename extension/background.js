'use strict';
importScripts('firewall.js');

// Register before the first asynchronous operation. Chrome can wake a
// suspended service worker specifically to deliver this message.
chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message?.type !== 'PROMPTGUARD_INSPECT') return false;
  wasm_bindgen({ module_or_path: chrome.runtime.getURL('firewall_bg.wasm') })
    .then(() => wasm_bindgen.inspect(message))
    .then(sendResponse)
    .catch(() => {
      console.warn('[PromptGuard] Inspection unavailable');
      sendResponse(null);
    });
  return true;
});
