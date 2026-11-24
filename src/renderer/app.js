'use strict';

(async function boot() {
  const envEl = document.getElementById('env');
  try {
    const [info, pong] = await Promise.all([window.api.info(), window.api.ping()]);
    document.getElementById('f-version').textContent = info.version;
    document.getElementById('f-electron').textContent = info.electron;
    document.getElementById('f-platform').textContent = info.platform;
    envEl.textContent = pong === 'pong' ? 'ipc ok' : 'ipc degraded';
    document.body.dataset.ready = 'true';
  } catch (err) {
    envEl.textContent = 'ipc failed';
    console.error(err);
  }
})();
