// What the worker's first request and a later one carried.
var first = fetch("/_webprobe/echo").then(function (answer) {
  return answer.json();
});
self.onconnect = function (event) {
  first.then(function (one) {
    fetch("/_webprobe/echo")
      .then(function (answer) {
        return answer.json();
      })
      .then(function (two) {
        event.ports[0].postMessage({
          agents: one.headers["user-agent"] + " " + two.headers["user-agent"],
          language: one.headers["accept-language"] || "absent",
        });
      });
  });
};
