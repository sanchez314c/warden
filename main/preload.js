'use strict';
// Typed window.warden bridge. Every channel is an explicit string; every
// argument the renderer sends is validated in the main process with zod.
const { contextBridge, ipcRenderer } = require('electron');

const CHANNELS = [
  'warden:get-snapshot',
  'warden:run-now',
  'warden:save-settings',
  'warden:open-link',
  'warden:baseline-mark-normal',
  'warden:baseline-add',
  'warden:baseline-remove',
  'warden:alerts-seen',
  'warden:save-xai-key',
  'warden:has-xai-key',
  'warden:replay-fixture',
];

const bridges = {};
for (const ch of CHANNELS) {
  bridges[ch.replace('warden:', '')] = (...args) => ipcRenderer.invoke(ch, ...args);
}

contextBridge.exposeInMainWorld('warden', {
  ...bridges,
  onSnapshot(cb) {
    if (typeof cb !== 'function') return () => {};
    const handler = (_e, snap) => cb(snap);
    ipcRenderer.on('warden:snapshot', handler);
    return () => ipcRenderer.removeListener('warden:snapshot', handler);
  },
  onFocusAlert(cb) {
    if (typeof cb !== 'function') return () => {};
    const handler = (_e, alertId) => cb(alertId);
    ipcRenderer.on('warden:focus-alert', handler);
    return () => ipcRenderer.removeListener('warden:focus-alert', handler);
  },
});
