// Browser push subscription for Ticket Tracker alerts
(function () {
  function urlBase64ToUint8Array(base64String) {
    const padding = '='.repeat((4 - base64String.length % 4) % 4);
    const base64 = (base64String + padding).replace(/-/g, '+').replace(/_/g, '/');
    const raw = atob(base64);
    const out = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
    return out;
  }

  window.initPush = async function (btn) {
    if (!('serviceWorker' in navigator) || !('PushManager' in window)) {
      btn.textContent = 'Push not supported in this browser';
      btn.disabled = true;
      return;
    }
    try {
      const reg = await navigator.serviceWorker.register('/sw.js', { updateViaCache: 'none' });
      await navigator.serviceWorker.ready;
      const res = await fetch('/push/vapid-public', { cache: 'no-cache' });
      const { publicKey } = await res.json();
      if (!publicKey || publicKey.length < 80) throw new Error('server returned an invalid VAPID key — hard-refresh the page (Ctrl+Shift+R) and try again');
      const sub = await reg.pushManager.subscribe({
        userVisibleOnly: true,
        applicationServerKey: urlBase64ToUint8Array(publicKey)
      });
      const csrf = document.querySelector('meta[name="csrf-token"]').content;
      await fetch('/push/subscribe', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
        body: JSON.stringify(sub)
      });
      btn.textContent = '🔔 Browser alerts enabled';
      btn.disabled = true;
    } catch (e) {
      let hint = e.name + ': ' + e.message;
      if (/push service/i.test(e.message)) {
        hint += ' — de push-service van je browser (FCM/Mozilla) is niet bereikbaar of weigerde de sleutel. In-app alerts en e-mail blijven wel werken.';
      }
      btn.textContent = 'Enable alerts failed — ' + hint;
      btn.title = hint;
    }
  };
})();
