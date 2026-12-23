/**
 * PromptGuard Chrome Extension — Popup Controller
 *
 * Manages the extension popup UI: toggle interception on/off,
 * check gateway health, detect current site.
 */

(function () {
  'use strict';

  const GATEWAY_URL = 'http://localhost:8000';
  const STORAGE_KEY = 'promptguard_enabled';

  const enableToggle = document.getElementById('enable-toggle');
  const gatewayDot = document.getElementById('gateway-dot');
  const gatewayStatus = document.getElementById('gateway-status');
  const currentSite = document.getElementById('current-site');

  // Load saved state
  chrome.storage.local.get([STORAGE_KEY], (result) => {
    const enabled = result[STORAGE_KEY] !== false;
    enableToggle.checked = enabled;
  });

  // Toggle handler
  enableToggle.addEventListener('change', () => {
    const enabled = enableToggle.checked;
    chrome.storage.local.set({ [STORAGE_KEY]: enabled });

    // Notify content scripts
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      if (tabs[0]) {
        chrome.tabs.sendMessage(tabs[0].id, {
          type: 'TOGGLE_PROMPTGUARD',
          enabled: enabled,
        }).catch(() => {});
      }
    });
  });

  // Check gateway health
  async function checkGateway() {
    try {
      const resp = await fetch(`${GATEWAY_URL}/health`, {
        signal: AbortSignal.timeout(3000),
      });
      if (resp.ok) {
        gatewayDot.className = 'status-dot online';
        gatewayStatus.textContent = 'Online';
        gatewayStatus.style.color = '#34d399';
      } else {
        throw new Error('Not OK');
      }
    } catch {
      gatewayDot.className = 'status-dot offline';
      gatewayStatus.textContent = 'Offline';
      gatewayStatus.style.color = '#f87171';
    }
  }

  // Detect current site
  async function detectCurrentSite() {
    try {
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      await wasm_bindgen({ module_or_path: chrome.runtime.getURL('firewall_bg.wasm') });
      const [name, color] = wasm_bindgen.site(new URL(tab.url).hostname).split('|');
      currentSite.textContent = name;
      currentSite.style.color = color;
    } catch {
      currentSite.textContent = '—';
    }
  }

  // Init
  checkGateway();
  detectCurrentSite();
})();
