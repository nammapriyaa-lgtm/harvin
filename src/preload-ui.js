'use strict';
const { contextBridge, ipcRenderer } = require('electron');
contextBridge.exposeInMainWorld('harvin', {
  send: (ch, ...a) => { if (typeof ch === 'string' && ch.startsWith('ui:')) ipcRenderer.send(ch, ...a); },
  invoke: (ch, ...a) => (typeof ch === 'string' && ch.startsWith('ui:')) ? ipcRenderer.invoke(ch, ...a) : Promise.reject(new Error('denied')),
  on: (ch, fn) => { if (typeof ch === 'string' && ch.startsWith('main:')) ipcRenderer.on(ch, (e, ...a) => fn(...a)); }
});
