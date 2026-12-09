//! The capability probes: one behaviour each, over the driver's own
//! transport, every verdict recorded with what was observed.

use std::path::Path;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use webprobe_driver::Driver;
use webprobe_driver::session::CALL_TIMEOUT;

use crate::Site;
use crate::Verdict;

/// One case: drive the browser, return what it did.
pub(crate) type Case = fn(&mut Driver, &Site, &Path) -> Result<Vec<Verdict>, String>;

/// Every case, in run order.
pub(crate) const CASES: &[(&str, Case)] = &[
    ("tripwire", tripwire),
    ("node-input", node_input),
    ("capability", capability),
    ("csp", csp),
    ("network", network),
    ("cascade", cascade),
    ("sequential", sequential),
    ("contexts", contexts),
];

/// The verdicts recorded against the verified managed build; the
/// binding leg asserts every case against exactly these.
pub(crate) fn recorded(case: &str) -> &'static [(&'static str, bool)] {
    match case {
        "tripwire" => &[
            ("isolated-world", true),
            ("wrap-installed", true),
            ("tripwire-report", true),
        ],
        "node-input" => &[
            ("click-node", true),
            ("check-node", true),
            ("fill-node", true),
            ("trusted-events", true),
            ("dblclick-absent", true),
            ("autoattach-flatten", true),
        ],
        "capability" => &[
            // Lands on 1.0.4 and 1.0.7; the light download refusal is a ruled v1
            // posture, not this probe's record.
            ("download-lands", true),
            ("sw-register", false),
            ("fontfaceset", true),
            ("no-cert-surface", true),
        ],
        "csp" => &[("csp-observable", false)],
        "network" => &[
            ("load-burst-reported", true),
            ("post-load-fetch-reported", true),
            ("console-error-observable", true),
            // Present on the verified build; the nightly override never
            // emits Runtime.exceptionThrown, which the divergence leg
            // reports.
            ("exception-thrown-observable", true),
        ],
        "cascade" => &[
            ("cascade-display", true),
            ("cascade-visibility", true),
            ("cascade-opacity", false),
            ("check-visibility", true),
            ("text-fidelity", true),
            ("ax-tree-readable", true),
            ("ax-hidden-marked", true),
        ],
        "sequential" => &[
            // 1.0.4 and 1.0.7 grant a second concurrent target; 1.0.2 refused it.
            ("concurrent-target-refused", false),
            ("jar-retained-close-recreate", true),
        ],
        "contexts" => &[
            ("context-jar-isolated", true),
            ("context-jar-empty-after-dispose", true),
        ],
        _ => &[],
    }
}

/// One verdict line, named and evidenced.
fn verdict(name: &str, pass: bool, detail: String) -> Verdict {
    Verdict {
        name: name.to_owned(),
        pass,
        detail,
    }
}

/// Navigate to `url` and await its load event on the event stream.
fn load(session: &webprobe_driver::session::Session, url: &str) -> Result<(), String> {
    let loads = session.subscribe("Page.loadEventFired");
    session
        .call("Page.navigate", json!({ "url": url }))
        .map_err(|e| format!("Page.navigate {url}: {e}"))?;
    loads
        .recv_timeout(Duration::from_secs(10))
        .map_err(|_| format!("no Page.loadEventFired for {url} within 10 s"))?;
    Ok(())
}

/// The page's readiness marker.
fn marker(session: &webprobe_driver::session::Session) -> Result<String, String> {
    session
        .evaluate("window.__webprobeMarker")
        .map_err(|e| format!("the marker read: {e}"))?
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| "the page set no marker".to_owned())
}

/// An expression that answers a JSON string, parsed.
fn eval_json(
    session: &webprobe_driver::session::Session,
    expression: &str,
) -> Result<Value, String> {
    let answer = session
        .evaluate(expression)
        .map_err(|e| format!("{expression}: {e}"))?;
    let text = answer
        .as_str()
        .ok_or_else(|| format!("{expression} answered {answer:?}, not a string"))?;
    serde_json::from_str(text).map_err(|e| format!("{expression}: {e} in {text}"))
}

/// An async expression awaited to a string answer.
fn eval_async(
    session: &webprobe_driver::session::Session,
    expression: &str,
) -> Result<String, String> {
    let out = session
        .call(
            "Runtime.evaluate",
            json!({ "expression": expression, "awaitPromise": true, "returnByValue": true }),
        )
        .map_err(|e| format!("{expression}: {e}"))?;
    out.get("result")
        .and_then(|result| result.get("value"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| format!("{expression} answered {out:?}"))
}

/// The node id of `selector`, through the DOM domain.
fn node_id(session: &webprobe_driver::session::Session, selector: &str) -> Result<i64, String> {
    session
        .call("DOM.enable", json!({}))
        .map_err(|e| format!("DOM.enable: {e}"))?;
    let document = session
        .call("DOM.getDocument", json!({ "depth": 1 }))
        .map_err(|e| format!("DOM.getDocument: {e}"))?;
    let root = document
        .pointer("/root/nodeId")
        .and_then(Value::as_i64)
        .ok_or_else(|| format!("DOM.getDocument answered {document:?}"))?;
    let found = session
        .call(
            "DOM.querySelector",
            json!({ "nodeId": root, "selector": selector }),
        )
        .map_err(|e| format!("DOM.querySelector {selector}: {e}"))?;
    found
        .get("nodeId")
        .and_then(Value::as_i64)
        .filter(|id| *id != 0)
        .ok_or_else(|| format!("{selector} did not resolve"))
}

/// The source installed on every new document: wraps the layout APIs so
/// a read reports itself over a runtime binding.
const WRAP: &str = r#"(function () {
  var report = function (name) {
    try { window.__webprobeTrip(name); } catch (e) {}
  };
  var computed = window.getComputedStyle;
  window.getComputedStyle = function (element, pseudo) {
    report('getComputedStyle');
    return computed.call(window, element, pseudo);
  };
  if (window.Element) {
    var rect = Element.prototype.getBoundingClientRect;
    Element.prototype.getBoundingClientRect = function () {
      report('getBoundingClientRect');
      return rect.call(this);
    };
  }
  window.__webprobeWrapInstalled = '1';
})()"#;

/// An isolated world plus a layout-API wrap that reports reads over a
/// binding: the mechanism a gated script evaluation under light needs.
fn tripwire(driver: &mut Driver, site: &Site, _dir: &Path) -> Result<Vec<Verdict>, String> {
    let url = site.url("/tripwire.html");
    let session = driver
        .attach(&url, None)
        .map_err(|e| format!("attach: {e}"))?;
    load(&session, &url)?;
    let page = marker(&session)?;
    if page != "tripwire" {
        return Err(format!("the page answered {page:?}"));
    }
    let tree = session
        .call("Page.getFrameTree", json!({}))
        .map_err(|e| format!("Page.getFrameTree: {e}"))?;
    let frame = tree
        .pointer("/frameTree/frame/id")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("Page.getFrameTree answered {tree:?}"))?
        .to_owned();
    let world = session.call(
        "Page.createIsolatedWorld",
        json!({ "frameId": frame, "worldName": "webprobe" }),
    );
    let context = world
        .as_ref()
        .ok()
        .and_then(|ok| ok.get("executionContextId"))
        .and_then(Value::as_i64);
    let in_world = match context {
        Some(context) => session
            .call(
                "Runtime.evaluate",
                json!({ "expression": "6 * 7", "contextId": context, "returnByValue": true }),
            )
            .ok()
            .and_then(|out| out.pointer("/result/value").cloned())
            .is_some_and(|value| value == json!(42)),
        None => false,
    };
    let world_detail = match &world {
        Ok(out) => format!("createIsolatedWorld answered {out:?}"),
        Err(why) => format!("createIsolatedWorld refused: {why}"),
    };
    let bound = driver.transport().subscribe("Runtime.bindingCalled");
    session
        .call("Runtime.addBinding", json!({ "name": "__webprobeTrip" }))
        .map_err(|e| format!("Runtime.addBinding: {e}"))?;
    session
        .call(
            "Page.addScriptToEvaluateOnNewDocument",
            json!({ "source": WRAP }),
        )
        .map_err(|e| format!("Page.addScriptToEvaluateOnNewDocument: {e}"))?;
    load(&session, &url)?;
    let installed = session
        .evaluate("String(window.__webprobeWrapInstalled || 'absent')")
        .map_err(|e| format!("the wrap probe: {e}"))?;
    let read = session
        .evaluate("String(getComputedStyle(document.body).display)")
        .map_err(|e| format!("the computed-style read: {e}"))?;
    let reported = bound.recv_timeout(Duration::from_secs(5));
    let trip = match &reported {
        Ok(event) => format!(
            "binding {} payload {:?}",
            event
                .params
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("?"),
            event.params.get("payload")
        ),
        Err(_) => "no Runtime.bindingCalled within 5 s".to_owned(),
    };
    let tripped = matches!(&reported, Ok(event)
        if event.params.get("payload").and_then(Value::as_str) == Some("getComputedStyle"));
    Ok(vec![
        verdict("isolated-world", in_world, world_detail),
        verdict(
            "wrap-installed",
            installed.as_str() == Some("1"),
            format!("the wrap marker answered {installed:?}"),
        ),
        verdict(
            "tripwire-report",
            tripped,
            format!("{trip}; computed display {read:?}"),
        ),
    ])
}

/// The node-addressed input surface: `LP.clickNode`/`LP.fillNode`, the
/// trust their events carry, the double-click surface, and flat
/// auto-attach.
fn node_input(driver: &mut Driver, site: &Site, _dir: &Path) -> Result<Vec<Verdict>, String> {
    let url = site.url("/input.html");
    let session = driver
        .attach(&url, None)
        .map_err(|e| format!("attach: {e}"))?;
    load(&session, &url)?;
    let page = marker(&session)?;
    if page != "input" {
        return Err(format!("the page answered {page:?}"));
    }
    let button = node_id(&session, "#btn")?;
    let field = node_id(&session, "#field")?;
    let checkbox = node_id(&session, "#box")?;
    let clicked = session.call("LP.clickNode", json!({ "nodeId": button }));
    let click_detail = match &clicked {
        Ok(out) => format!("accepted, answered {out:?}"),
        Err(why) => format!("refused: {why}"),
    };
    let _ = session.call("LP.clickNode", json!({ "nodeId": checkbox }));
    let checked = session
        .evaluate("String(document.getElementById('box').checked)")
        .map_err(|e| format!("the checkbox read: {e}"))?;
    let filled = session.call("LP.fillNode", json!({ "nodeId": field, "text": "typed" }));
    let value = session
        .evaluate("String(document.getElementById('field').value || '')")
        .map_err(|e| format!("the field read: {e}"))?;
    let _ = session.call("LP.clickNode", json!({ "nodeId": button }));
    let _ = session.call("LP.clickNode", json!({ "nodeId": button }));
    let events = eval_json(&session, "JSON.stringify(window.__webprobeEvents || [])")?;
    let entries = events
        .as_array()
        .ok_or_else(|| format!("the events answered {events:?}"))?;
    let clicks = entries
        .iter()
        .filter(|entry| entry.get("kind") == Some(&json!("click")))
        .count();
    let dblclicks = entries
        .iter()
        .filter(|entry| entry.get("kind") == Some(&json!("dblclick")))
        .count();
    let untrusted = entries
        .iter()
        .filter(|entry| entry.get("trusted") == Some(&json!(false)))
        .count();
    let trusted = !entries.is_empty() && untrusted == 0;
    // One target stays open for the DOM probes above; the auto-attach
    // probe needs a free target slot, and light holds one target at a
    // time, so the session's target closes first.
    let transport = driver.transport().clone();
    let attached = transport.subscribe("Target.attachedToTarget");
    let auto = transport.call(
        "Target.setAutoAttach",
        json!({ "autoAttach": true, "waitForDebuggerOnStart": false, "flatten": true }),
        None,
        CALL_TIMEOUT,
    );
    let mut auto_detail = match &auto {
        Ok(_) => "setAutoAttach accepted".to_owned(),
        Err(why) => format!("setAutoAttach refused: {why}"),
    };
    let mut attached_ok = false;
    if auto.is_ok() {
        let _ = driver.close_target(&session);
        match transport.call(
            "Target.createTarget",
            json!({ "url": site.url("/tripwire.html") }),
            None,
            CALL_TIMEOUT,
        ) {
            Ok(created) => {
                let target = created
                    .get("targetId")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                match attached.recv_timeout(Duration::from_secs(5)) {
                    Ok(event) => {
                        attached_ok = event.params.get("sessionId").is_some();
                        auto_detail.push_str(&format!(
                            "; attachToTarget event for {target}: {attached_ok}"
                        ));
                    }
                    Err(_) => auto_detail.push_str("; no attachToTarget event within 5 s"),
                }
                let _ = transport.call(
                    "Target.closeTarget",
                    json!({ "targetId": target }),
                    None,
                    CALL_TIMEOUT,
                );
            }
            Err(why) => auto_detail.push_str(&format!("; the probe target: {why}")),
        }
    }
    Ok(vec![
        verdict(
            "click-node",
            clicked.is_ok() && clicks >= 1,
            format!("{click_detail}; {clicks} click event(s) recorded"),
        ),
        verdict(
            "check-node",
            checked.as_str() == Some("true"),
            format!("the checkbox answered {checked:?}"),
        ),
        verdict(
            "fill-node",
            filled.is_ok() && value.as_str() == Some("typed"),
            match &filled {
                Ok(_) => format!("the field answered {value:?}"),
                Err(why) => format!("fillNode refused: {why}; field {value:?}"),
            },
        ),
        verdict(
            "trusted-events",
            trusted,
            format!("{untrusted} of {} event(s) untrusted", entries.len()),
        ),
        verdict(
            "dblclick-absent",
            dblclicks == 0,
            format!("{dblclicks} dblclick event(s) across two clicks"),
        ),
        verdict("autoattach-flatten", attached_ok, auto_detail),
    ])
}

/// The capability surface that stays in question under light: a
/// download, service workers, the font set, and the certificate
/// surface's absence.
fn capability(driver: &mut Driver, site: &Site, dir: &Path) -> Result<Vec<Verdict>, String> {
    let url = site.url("/download.html");
    let session = driver
        .attach(&url, None)
        .map_err(|e| format!("attach: {e}"))?;
    load(&session, &url)?;
    let page = marker(&session)?;
    if page != "download" {
        return Err(format!("the page answered {page:?}"));
    }
    let sink = dir.join("downloads");
    std::fs::create_dir_all(&sink).map_err(|e| format!("{}: {e}", sink.display()))?;
    let behavior = driver.transport().call(
        "Browser.setDownloadBehavior",
        json!({ "behavior": "allow", "downloadPath": sink }),
        None,
        CALL_TIMEOUT,
    );
    let behavior_detail = match &behavior {
        Ok(_) => format!("setDownloadBehavior accepted for {}", sink.display()),
        Err(why) => format!("setDownloadBehavior refused: {why}"),
    };
    session
        .evaluate("document.getElementById('get').click()")
        .map_err(|e| format!("the anchor click: {e}"))?;
    let waited = Instant::now();
    let mut landed = None;
    while waited.elapsed() < Duration::from_secs(5) {
        let entries = std::fs::read_dir(&sink).map_err(|e| format!("{}: {e}", sink.display()))?;
        let found = entries.flatten().next();
        if let Some(entry) = found {
            landed = Some(entry.file_name().to_string_lossy().into_owned());
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let download_ok = behavior.is_ok() && landed.is_some();
    let service = eval_json(
        &session,
        "JSON.stringify({ sw: typeof navigator.serviceWorker })",
    )?;
    let sw_type = service
        .get("sw")
        .and_then(Value::as_str)
        .unwrap_or("?")
        .to_owned();
    let registered = eval_async(
        &session,
        "(async () => { \
         try { \
         if (!navigator.serviceWorker) { return 'absent'; } \
         const reg = await navigator.serviceWorker.register('/sw.js'); \
         return 'state:' + reg.scope; \
         } catch (e) { return 'error:' + (e && e.message ? e.message : String(e)); } \
         })()",
    )?;
    let fonts = eval_json(
        &session,
        "JSON.stringify({ \
         typeof: typeof document.fonts, \
         status: document.fonts ? document.fonts.status : 'absent', \
         check: document.fonts && typeof document.fonts.check ? 'present' : 'absent' \
         })",
    )?;
    let fonts_ready = eval_async(
        &session,
        "(async () => { \
         try { \
         if (!document.fonts) { return 'absent'; } \
         await document.fonts.ready; \
         return document.fonts.status; \
         } catch (e) { return 'error:' + (e && e.message ? e.message : String(e)); } \
         })()",
    )?;
    let fonts_present = fonts.get("typeof") == Some(&json!("object"))
        && fonts.get("status") == Some(&json!("loaded"));
    let methods = std::fs::read_to_string("pkg/rs/driver/protocol/lightpanda-methods.txt")
        .map_err(|e| format!("the vendored method list (run from the repo root): {e}"))?;
    // The certificate surface that matters is the client side: importing
    // or selecting a client certificate. Ignoring server-certificate
    // errors is a different, present command and must not count.
    let cert_lines = methods
        .lines()
        .filter(|line| {
            let line = line.to_lowercase();
            line.contains("clientcert") || line.contains("setcertificate")
        })
        .count();
    Ok(vec![
        verdict(
            "download-lands",
            download_ok,
            format!(
                "{behavior_detail}; landed {:?} after {} ms",
                landed,
                waited.elapsed().as_millis()
            ),
        ),
        verdict(
            "sw-register",
            registered.starts_with("state:"),
            format!("navigator.serviceWorker {sw_type:?}; register answered {registered:?}"),
        ),
        verdict(
            "fontfaceset",
            fonts_present,
            format!("document.fonts {fonts:?}; ready answered {fonts_ready:?}"),
        ),
        verdict(
            "no-cert-surface",
            cert_lines == 0,
            format!("{cert_lines} certificate command(s) in the vendored dispatch"),
        ),
    ])
}

/// Whether a content-security-policy violation is observable on any
/// event channel.
fn csp(driver: &mut Driver, site: &Site, _dir: &Path) -> Result<Vec<Verdict>, String> {
    let session = driver
        .attach("about:blank", None)
        .map_err(|e| format!("attach: {e}"))?;
    session
        .call("Log.enable", json!({}))
        .map_err(|e| format!("Log.enable: {e}"))?;
    session
        .call("Network.enable", json!({}))
        .map_err(|e| format!("Network.enable: {e}"))?;
    let entries = driver.transport().subscribe("Log.entryAdded");
    let console = driver.transport().subscribe("Runtime.consoleAPICalled");
    let failed = driver.transport().subscribe("Network.loadingFailed");
    let url = site.url("/csp.html");
    load(&session, &url)?;
    let mark = session
        .evaluate("String(document.getElementById('mark') ? document.getElementById('mark').textContent : 'gone')")
        .map_err(|e| format!("the mark read: {e}"))?;
    if mark != "csp" {
        return Err(format!("the csp page answered {mark:?}"));
    }
    let mut seen: Vec<(String, Value)> = Vec::new();
    let until = Instant::now() + Duration::from_secs(3);
    loop {
        let remaining = until.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let next = remaining.min(Duration::from_millis(200));
        for (name, channel) in [
            ("Log.entryAdded", &entries),
            ("Runtime.consoleAPICalled", &console),
            ("Network.loadingFailed", &failed),
        ] {
            if let Ok(event) = channel.recv_timeout(next) {
                seen.push((name.to_owned(), event.params));
            }
        }
    }
    let hits = seen
        .iter()
        .filter(|(_, params)| {
            let text = params.to_string();
            text.to_lowercase().contains("content security policy") || text.contains("CSP")
        })
        .count();
    let detail = if seen.is_empty() {
        "no Log, console or loadingFailed event within 3 s".to_owned()
    } else {
        format!(
            "{} event(s): {}",
            seen.len(),
            seen.iter()
                .map(|(name, params)| format!("{name} {params}"))
                .collect::<Vec<_>>()
                .join(" | ")
        )
    };
    Ok(vec![verdict("csp-observable", hits > 0, detail)])
}

/// Whether request activity and the guard event channels are observable
/// as they happen: what `wait-network-idle` and the run guards stand on.
/// The subscriptions are taken before the navigation, so nothing is
/// lost to attach ordering.
fn network(driver: &mut Driver, site: &Site, _dir: &Path) -> Result<Vec<Verdict>, String> {
    let sent = driver.transport().subscribe("Network.requestWillBeSent");
    let console = driver.transport().subscribe("Runtime.consoleAPICalled");
    let thrown = driver.transport().subscribe("Runtime.exceptionThrown");
    let session = driver
        .attach("about:blank", None)
        .map_err(|e| format!("attach: {e}"))?;
    session
        .call("Network.enable", json!({}))
        .map_err(|e| format!("Network.enable: {e}"))?;
    let url = site.url("/network.html");
    load(&session, &url)?;
    let page = marker(&session)?;
    if page != "network" {
        return Err(format!("the page answered {page:?}"));
    }
    // The post-load fetch fires 300 ms in; drain four seconds, enough
    // for it to start and finish, before judging what was reported.
    let until = Instant::now() + Duration::from_secs(4);
    let mut requests: Vec<String> = Vec::new();
    let mut console_errors = 0usize;
    let mut exceptions = 0usize;
    let mut observed = String::new();
    loop {
        let remaining = until.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let next = remaining.min(Duration::from_millis(100));
        while let Ok(event) = sent.recv_timeout(next.min(Duration::from_millis(100))) {
            if let Some(url) = event.params.pointer("/request/url").and_then(Value::as_str) {
                requests.push(url.to_owned());
            }
        }
        while let Ok(event) = console.try_recv() {
            if event.params.get("type").and_then(Value::as_str) == Some("error") {
                console_errors += 1;
            }
        }
        while let Ok(event) = thrown.try_recv() {
            if event.params.get("exceptionDetails").is_some() {
                exceptions += 1;
            }
        }
    }
    // The fetch must itself have run, or the report says nothing about
    // the backend's honesty.
    let fetched = session
        .evaluate("String(window.__webprobeFetched || 'unset')")
        .map_err(|e| format!("the fetch marker: {e}"))?;
    if fetched.as_str() != Some("done") && fetched.as_str() != Some("error:0") {
        return Err(format!("the late fetch never ran: {fetched:?}"));
    }
    // The guard channels are probed by explicit use: a console error
    // call and an uncaught timer exception, each after the subscription.
    session
        .call(
            "Runtime.evaluate",
            json!({ "expression": "console.error('probe')", "returnByValue": true }),
        )
        .map_err(|e| format!("the console error: {e}"))?;
    session
        .call(
            "Runtime.evaluate",
            json!({
                "expression": "setTimeout(function(){null.probe;},10)",
                "returnByValue": true
            }),
        )
        .map_err(|e| format!("the timer exception: {e}"))?;
    let until = Instant::now() + Duration::from_secs(2);
    while Instant::now() < until {
        if console.try_recv().is_ok() {
            console_errors += 1;
        }
        if thrown.try_recv().is_ok() {
            exceptions += 1;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let burst = requests.iter().any(|seen| seen.ends_with("/network.html"));
    let late = requests.iter().any(|seen| seen.ends_with("/late.json"));
    observed.push_str(&format!(
        "{} request(s) reported; {} console error(s); {} exception event(s)",
        requests.len(),
        console_errors,
        exceptions
    ));
    Ok(vec![
        verdict("load-burst-reported", burst, observed.clone()),
        verdict(
            "post-load-fetch-reported",
            late,
            format!(
                "the late fetch ran {fetched:?}; reported: {}",
                if late { "yes" } else { "no" }
            ),
        ),
        verdict(
            "console-error-observable",
            console_errors > 0,
            format!("{observed}; explicit probe"),
        ),
        verdict(
            "exception-thrown-observable",
            exceptions > 0,
            format!("{observed}; explicit probe"),
        ),
    ])
}

/// Whether the style cascade answers honestly under light: the states
/// `wait visible`/`hidden` and text reads depend on, and what the
/// accessibility tree says about a hidden element.
fn cascade(driver: &mut Driver, site: &Site, _dir: &Path) -> Result<Vec<Verdict>, String> {
    let url = site.url("/cascade.html");
    let session = driver
        .attach(&url, None)
        .map_err(|e| format!("attach: {e}"))?;
    load(&session, &url)?;
    let page = marker(&session)?;
    if page != "cascade" {
        return Err(format!("the page answered {page:?}"));
    }
    let states = eval_json(
        &session,
        r#"JSON.stringify((function () {
          var ids = ['normal', 'none', 'hidden', 'transparent', 'offscreen'];
          var out = {};
          ids.forEach(function (id) {
            var el = document.getElementById(id);
            var cs = getComputedStyle(el);
            var rect = el.getBoundingClientRect();
            out[id] = {
              display: cs.display,
              visibility: cs.visibility,
              opacity: cs.opacity,
              checkVisibility: typeof el.checkVisibility === 'function'
                ? el.checkVisibility()
                : 'absent',
              rect: [rect.x, rect.y, rect.width, rect.height].join(','),
            };
          });
          out.hiddenText = document.getElementById('none').textContent;
          out.visibleText = document.getElementById('normal').textContent;
          return out;
        })())"#,
    )?;
    let display_of = |id: &str| {
        states
            .pointer(&format!("/{id}/display"))
            .cloned()
            .unwrap_or(Value::Null)
    };
    let visibility_of = |id: &str| {
        states
            .pointer(&format!("/{id}/visibility"))
            .cloned()
            .unwrap_or(Value::Null)
    };
    let checked_of = |id: &str| states.pointer(&format!("/{id}/checkVisibility")).cloned();
    let hidden_text = states
        .get("hiddenText")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let visible_text = states
        .get("visibleText")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let ax_enabled = session.call("Accessibility.enable", json!({}));
    let mut ax_detail = match &ax_enabled {
        Ok(_) => "Accessibility.enable accepted".to_owned(),
        Err(why) => format!("Accessibility.enable refused: {why}"),
    };
    let mut queried = session.call("Accessibility.queryAXTree", json!({}));
    if queried.is_err() {
        let button = node_id(&session, "#ax-button")?;
        queried = session.call("Accessibility.queryAXTree", json!({ "nodeId": button }));
    }
    // What the tree says about a display:none subtree: the fact the
    // role/label locators' hidden handling rests on.
    let hidden_ax = node_id(&session, "#none")
        .ok()
        .and_then(|node| {
            session
                .call("Accessibility.queryAXTree", json!({ "nodeId": node }))
                .ok()
        })
        .and_then(|out| {
            out.get("nodes")
                .and_then(Value::as_array)
                .and_then(|nodes| nodes.first().cloned())
        });
    let (hidden_marked, hidden_detail) = match &hidden_ax {
        Some(node) => (
            node.get("ignored") == Some(&json!(true)),
            format!("the display:none node answered {node:?}"),
        ),
        None => (false, "the display:none node did not answer".to_owned()),
    };
    let (ax_ok, ax_count) = match &queried {
        Ok(out) => (
            out.get("nodes").and_then(Value::as_array).is_some(),
            out.get("nodes").and_then(Value::as_array).map(Vec::len),
        ),
        Err(_) => (false, None),
    };
    match &queried {
        Ok(out) => ax_detail.push_str(&format!("; queryAXTree answered {out:?}")),
        Err(why) => ax_detail.push_str(&format!("; queryAXTree refused: {why}")),
    }
    let geometry = ["none", "normal", "offscreen"]
        .iter()
        .map(|id| {
            format!(
                "{id}: display {:?} rect {:?}",
                display_of(id),
                states
                    .pointer(&format!("/{id}/rect"))
                    .cloned()
                    .unwrap_or(Value::Null)
            )
        })
        .collect::<Vec<_>>()
        .join("; ");
    Ok(vec![
        verdict(
            "cascade-display",
            display_of("none") == json!("none") && display_of("normal") == json!("block"),
            format!(
                "none {:?}, normal {:?}; {geometry}",
                display_of("none"),
                display_of("normal")
            ),
        ),
        verdict(
            "cascade-visibility",
            visibility_of("hidden") == json!("hidden")
                && visibility_of("normal") == json!("visible"),
            format!(
                "hidden {:?}, normal {:?}",
                visibility_of("hidden"),
                visibility_of("normal")
            ),
        ),
        verdict(
            "cascade-opacity",
            states.pointer("/transparent/opacity") == Some(&json!("0"))
                && states.pointer("/normal/opacity") == Some(&json!("1")),
            format!(
                "transparent {:?}, normal {:?}",
                states
                    .pointer("/transparent/opacity")
                    .cloned()
                    .unwrap_or(Value::Null),
                states
                    .pointer("/normal/opacity")
                    .cloned()
                    .unwrap_or(Value::Null)
            ),
        ),
        verdict(
            "check-visibility",
            checked_of("none") == Some(json!(false)) && checked_of("normal") == Some(json!(true)),
            format!(
                "none {:?}, normal {:?}",
                checked_of("none").unwrap_or(Value::Null),
                checked_of("normal").unwrap_or(Value::Null)
            ),
        ),
        verdict(
            "text-fidelity",
            hidden_text == "Display noneHidden child" && visible_text == "Normal text",
            format!("hidden {hidden_text:?}, visible {visible_text:?}"),
        ),
        verdict(
            "ax-tree-readable",
            ax_ok,
            format!("{ax_detail}; node count {ax_count:?}"),
        ),
        verdict("ax-hidden-marked", hidden_marked, hidden_detail),
    ])
}

/// Sequential pages under light: the default jar across
/// close-and-recreate, and the one concurrent target the process
/// refuses.
fn sequential(driver: &mut Driver, site: &Site, _dir: &Path) -> Result<Vec<Verdict>, String> {
    let url = site.url("/jar.html");
    let first = driver
        .attach(&url, None)
        .map_err(|e| format!("attach: {e}"))?;
    load(&first, &url)?;
    let page = marker(&first)?;
    if page != "jar" {
        return Err(format!("the page answered {page:?}"));
    }
    let written = first
        .evaluate("document.cookie = 'webprobeJar=1; path=/'; document.cookie")
        .map_err(|e| format!("the cookie write: {e}"))?;
    if written
        .as_str()
        .is_none_or(|text| !text.contains("webprobeJar"))
    {
        return Err(format!("the cookie write answered {written:?}"));
    }
    // While one target is open, a second concurrent target: the one
    // process, one target rule the class table's cardinality mark rests
    // on.
    let concurrent = driver.transport().call(
        "Target.createTarget",
        json!({ "url": url }),
        None,
        CALL_TIMEOUT,
    );
    let concurrent_detail = match &concurrent {
        Ok(created) => format!("a second target was granted: {created:?}"),
        Err(why) => format!("refused: {why}"),
    };
    driver
        .close_target(&first)
        .map_err(|e| format!("the first close: {e}"))?;
    let second = driver
        .attach(&url, None)
        .map_err(|e| format!("re-attach: {e}"))?;
    load(&second, &url)?;
    let retained = second
        .evaluate("document.cookie")
        .map_err(|e| format!("the cookie read: {e}"))?;
    let retained_ok = retained
        .as_str()
        .is_some_and(|text| text.contains("webprobeJar"));
    driver
        .close_target(&second)
        .map_err(|e| format!("the second close: {e}"))?;
    Ok(vec![
        verdict(
            "concurrent-target-refused",
            concurrent.is_err(),
            concurrent_detail,
        ),
        verdict(
            "jar-retained-close-recreate",
            retained_ok,
            format!("the reopened page answered {retained:?}"),
        ),
    ])
}

/// Browser contexts under light, in a browser that never opened a
/// default-context target first: a context's page holds its own jar,
/// and a disposed context's replacement starts empty.
fn contexts(driver: &mut Driver, site: &Site, _dir: &Path) -> Result<Vec<Verdict>, String> {
    let url = site.url("/jar.html");
    let transport = driver.transport().clone();
    let opened = transport.call("Target.getTargets", json!({}), None, CALL_TIMEOUT);
    let standing = match &opened {
        Ok(out) => format!(
            "{} standing target(s)",
            out.get("targetInfos")
                .and_then(Value::as_array)
                .map(Vec::len)
                .unwrap_or(0)
        ),
        Err(why) => format!("getTargets refused: {why}"),
    };
    let context = transport
        .call("Target.createBrowserContext", json!({}), None, CALL_TIMEOUT)
        .map_err(|e| format!("createBrowserContext: {e}"))?;
    let first_context = context
        .get("browserContextId")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("createBrowserContext answered {context:?}"))?
        .to_owned();
    let (isolated_ok, isolated_detail, context_target) =
        match page_in_context(&transport, &first_context, &url, "ctxJar=1; path=/") {
            Ok(found) => found,
            Err(why) => return Err(format!("{standing}; the context page: {why}")),
        };
    transport
        .call(
            "Target.closeTarget",
            json!({ "targetId": context_target }),
            None,
            CALL_TIMEOUT,
        )
        .map_err(|e| format!("the context target close: {e}"))?;
    transport
        .call(
            "Target.disposeBrowserContext",
            json!({ "browserContextId": first_context }),
            None,
            CALL_TIMEOUT,
        )
        .map_err(|e| format!("disposeBrowserContext: {e}"))?;
    let replacement = transport
        .call("Target.createBrowserContext", json!({}), None, CALL_TIMEOUT)
        .map_err(|e| format!("the replacement context: {e}"))?;
    let second_context = replacement
        .get("browserContextId")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("the replacement answered {replacement:?}"))?
        .to_owned();
    let (empty_ok, empty_detail, target) =
        match page_in_context(&transport, &second_context, &url, "") {
            Ok(found) => found,
            Err(why) => return Err(format!("the replacement page: {why}")),
        };
    transport
        .call(
            "Target.closeTarget",
            json!({ "targetId": target }),
            None,
            CALL_TIMEOUT,
        )
        .map_err(|e| format!("the replacement target close: {e}"))?;
    transport
        .call(
            "Target.disposeBrowserContext",
            json!({ "browserContextId": second_context }),
            None,
            CALL_TIMEOUT,
        )
        .map_err(|e| format!("the replacement dispose: {e}"))?;
    Ok(vec![
        verdict(
            "context-jar-isolated",
            isolated_ok,
            format!("{standing}; {isolated_detail}"),
        ),
        verdict("context-jar-empty-after-dispose", empty_ok, empty_detail),
    ])
}

/// Open one page inside `context`, set `cookie` there when non-empty,
/// and answer whether the page's jar holds only what that context wrote
/// (plus nothing from the default jar). The target id is returned for
/// the caller to close.
fn page_in_context(
    transport: &webprobe_driver::Transport,
    context: &str,
    url: &str,
    cookie: &str,
) -> Result<(bool, String, String), String> {
    let created = transport
        .call(
            "Target.createTarget",
            json!({ "url": url, "browserContextId": context }),
            None,
            CALL_TIMEOUT,
        )
        .map_err(|e| format!("createTarget in context: {e}"))?;
    let target = created
        .get("targetId")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("createTarget answered {created:?}"))?
        .to_owned();
    let attached = transport
        .call(
            "Target.attachToTarget",
            json!({ "targetId": target, "flatten": true }),
            None,
            CALL_TIMEOUT,
        )
        .map_err(|e| format!("attachToTarget in context: {e}"))?;
    let session = attached
        .get("sessionId")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("attachToTarget answered {attached:?}"))?
        .to_owned();
    let evaluate = |expression: &str| {
        transport
            .call(
                "Runtime.evaluate",
                json!({ "expression": expression, "returnByValue": true }),
                Some(&session),
                CALL_TIMEOUT,
            )
            .map_err(|e| format!("{expression}: {e}"))
    };
    // A freshly created target navigates while we attach; wait for the
    // page's marker, bounded, before touching its jar.
    let ready = Instant::now();
    loop {
        let marker = evaluate("window.__webprobeMarker")
            .ok()
            .and_then(|out| out.pointer("/result/value").cloned())
            .unwrap_or(Value::Null);
        if marker == json!("jar") || ready.elapsed() > Duration::from_secs(10) {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let wrote = if cookie.is_empty() {
        String::new()
    } else {
        evaluate(&format!("document.cookie = {cookie:?}; 'written'"))?
            .pointer("/result/value")
            .cloned()
            .unwrap_or(Value::Null)
            .to_string()
    };
    let read = evaluate("document.cookie")?
        .pointer("/result/value")
        .cloned()
        .unwrap_or(Value::Null);
    let jar = read.as_str().unwrap_or_default();
    let own = if cookie.is_empty() {
        jar.is_empty()
    } else {
        jar.contains("ctxJar") && !jar.contains("webprobeJar")
    };
    Ok((
        own,
        format!("wrote {wrote:?}; the context page's jar answered {jar:?}"),
        target,
    ))
}
