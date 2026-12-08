// A service worker of the identity page: on a message it sends its own
// request to the echo and answers the headers that request carried.
self.addEventListener("install", function () {
  self.skipWaiting();
});
self.addEventListener("message", function (event) {
  var source = event.source;
  event.waitUntil(
    fetch("/_webprobe/echo")
      .then(function (answer) {
        return answer.json();
      })
      .then(function (seen) {
        source.postMessage({
          agent: seen.headers["user-agent"] || "absent",
          language: seen.headers["accept-language"] || "absent",
        });
      }),
  );
});
