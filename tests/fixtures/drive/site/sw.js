const CACHE = 'webprobe-sw-v1';
self.addEventListener('install', (event) => {
    event.waitUntil(caches.open(CACHE).then((cache) =>
        cache.put('probed.txt', new Response('from-sw-cache', {
            headers: { 'content-type': 'text/plain' },
        }))));
    self.skipWaiting();
});
self.addEventListener('activate', (event) => {
    event.waitUntil(clients.claim());
});
self.addEventListener('fetch', (event) => {
    if (event.request.url.endsWith('probed.txt')) {
        event.respondWith(caches.match('probed.txt'));
    } else if (event.request.url.endsWith('late.json')) {
        event.respondWith(fetch(event.request));
    }
});
