// A service worker that installs and activates without caching, so a
// registration probe can watch it reach `activated`.
self.addEventListener('install', function () {
  self.skipWaiting();
});
self.addEventListener('activate', function (event) {
  event.waitUntil(self.clients.claim());
});
