// One marker span, so a run proves the extension injected.
const span = document.createElement("span");
span.setAttribute("data-testid", "marker");
span.textContent = "loaded-by-extension";
document.body.appendChild(span);
