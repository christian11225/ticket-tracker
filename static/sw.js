// Ticket Tracker service worker — shows push notifications and focuses the app on click
self.addEventListener('push', function (event) {
  let data = { title: 'Ticket Tracker', body: '' };
  try { data = event.data ? event.data.json() : data; } catch (e) {}
  event.waitUntil(
    self.registration.showNotification(data.title || 'Ticket Tracker', {
      body: data.body || '',
      icon: '/static/icon.png',
      tag: 'ticket-alert'
    })
  );
});

self.addEventListener('notificationclick', function (event) {
  event.notification.close();
  event.waitUntil(clients.openWindow('/'));
});
