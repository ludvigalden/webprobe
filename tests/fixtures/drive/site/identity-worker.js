// A dedicated worker of the identity page: its own request to the
// echo, sent from the worker target, names the headers it carried.
fetch("/_webprobe/echo")
  .then(function (answer) {
    return answer.json();
  })
  .then(function (seen) {
    postMessage({
      agent: seen.headers["user-agent"] || "absent",
      language: seen.headers["accept-language"] || "absent",
    });
  });
