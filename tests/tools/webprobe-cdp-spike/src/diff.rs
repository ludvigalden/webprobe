//! The cross-class locator diff (spike S8): the captured portal
//! states replayed under both managed classes, every journey locator
//! resolved by the product's own matcher, match lists compared.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use serde_json::{Value as Json, json};
use webprobe_driver::matches_over;
use webprobe_driver::session::Session;
use webprobe_lease::Class;

use crate::{Browser, Site, lab, managed_chromium, managed_lightpanda, no_processes, scratch};

/// One state's measurements, in coverage order: each locator with its
/// gate flag and its ordered match list.
type StateMeasures = Vec<(String, bool, Vec<Measured>)>;

/// One locator of the coverage list: the state page it belongs to, its
/// spelling, and whether a cross-class difference gates the verdict.
struct Row {
    state: String,
    locator: String,
    gate: bool,
}

/// One resolved match as the diff reads it: the product match plus the
/// element's DOM signature and the per-session backend id it resolved
/// through (recorded, never compared across classes).
struct Measured {
    backend: i64,
    role: String,
    name: String,
    signature: String,
}

/// One class's whole measurement, plus — for the exotic-role page —
/// each exotic element's emitted role keyed by its data-testid.
struct Leg {
    per_state: Vec<(String, StateMeasures)>,
    roles_by_testid: BTreeMap<String, String>,
}

/// The diff entry point: both managed classes, one coverage list, one
/// verdict. Exits 0 only on zero gate differences.
pub(crate) fn run(fixtures: &Path) -> ExitCode {
    match diff(fixtures) {
        Ok(summary) => {
            println!("locator diff: {summary}");
            ExitCode::SUCCESS
        }
        Err(why) => {
            eprintln!("webprobe-cdp-spike: {why}");
            ExitCode::FAILURE
        }
    }
}

fn diff(fixtures: &Path) -> Result<String, String> {
    let portal = fixtures.join("portal");
    let rows = coverage(&portal.join("locators.txt"))?;
    let mut states: Vec<String> = Vec::new();
    for row in &rows {
        if !states.contains(&row.state) {
            states.push(row.state.clone());
        }
    }
    let started = std::time::Instant::now();
    let light = leg(&managed_lightpanda()?, &portal, &rows, &states)?;
    let full = leg(&managed_chromium()?, &portal, &rows, &states)?;
    println!(
        "  both classes measured in {} ms",
        started.elapsed().as_millis()
    );

    let mut differences: Vec<String> = Vec::new();
    let mut observations: Vec<String> = Vec::new();
    let mut measurements = 0_usize;
    for ((state, light_rows), (_, full_rows)) in light.per_state.iter().zip(&full.per_state) {
        for ((locator, gate, light_matches), (_, _, full_matches)) in
            light_rows.iter().zip(full_rows.iter())
        {
            measurements += 1;
            print_matches(state, locator, "light", light_matches);
            print_matches(state, locator, "full", full_matches);
            if let Some(why) = list_difference(light_matches, full_matches) {
                let line = format!("{state} / {locator}: {why}");
                if *gate {
                    differences.push(line);
                } else {
                    observations.push(line);
                }
            }
        }
    }

    // The exotic-role emission check (G-L3): each exotic element's
    // emitted role, by signature key, light against full. The corpus's
    // own roles gate; the bogus token is the fallback observation.
    for (testid, light_role) in &light.roles_by_testid {
        let full_role = full.roles_by_testid.get(testid);
        let line = format!(
            "exotic-roles / {testid}: emitted role light={light_role:?} full={full_role:?}"
        );
        println!("  {line}");
        match full_role {
            Some(full_role) if full_role == light_role => {}
            _ => {
                if testid == "exotic-bogus" {
                    observations.push(line);
                } else {
                    differences.push(line);
                }
            }
        }
    }
    for testid in full.roles_by_testid.keys() {
        if !light.roles_by_testid.contains_key(testid) {
            differences.push(format!(
                "exotic-roles / {testid}: present in the full tree, absent in the light tree"
            ));
        }
    }

    for observation in &observations {
        println!("  observation (recorded, not a gate): {observation}");
    }
    if differences.is_empty() {
        return Ok(format!(
            "{measurements} locator measurements across {} states, {} emitted-role comparisons, \
             zero gate differences",
            states.len(),
            light.roles_by_testid.len()
        ));
    }
    Err(format!(
        "{} cross-class gate difference(s): {}",
        differences.len(),
        differences.join("; ")
    ))
}

/// The coverage list: `<state> <locator> <gate|observation>` per line,
/// comments and blanks skipped. An empty list is a failure, not a pass.
fn coverage(path: &Path) -> Result<Vec<Row>, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut rows = Vec::new();
    for line in text.lines() {
        let line = line.trim_end();
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        let mut words = line.split('\t').map(str::trim);
        let state = words.next().filter(|word| !word.is_empty());
        let locator = words.next().filter(|word| !word.is_empty());
        let (state, locator) = match (state, locator) {
            (Some(state), Some(locator)) => (state, locator),
            _ => return Err(format!("{}: a coverage row is not state and locator", line)),
        };
        let gate = !matches!(words.next(), Some("observation"));
        rows.push(Row {
            state: state.to_owned(),
            locator: locator.to_owned(),
            gate,
        });
    }
    if rows.is_empty() {
        return Err(format!("{} names no locator", path.display()));
    }
    Ok(rows)
}

/// One class's measurement pass: lease, launch, serve the portal
/// pages, resolve every locator of every state, tear the browser down
/// whole.
fn leg(browser: &Browser, portal: &Path, rows: &[Row], states: &[String]) -> Result<Leg, String> {
    let dir = scratch("locator-diff")?;
    let started = std::time::Instant::now();
    let driven = (|| {
        let mut lab = lab(browser, &dir)?;
        let site = Site::serve_dir(portal)?;
        let first = format!("/{}.html", states[0]);
        let url = site.url(&first);
        let session = lab
            .driver
            .attach(&url, None)
            .map_err(|e| format!("attach: {e}"))?;
        let mut per_state = Vec::new();
        let mut roles_by_testid = BTreeMap::new();
        for state in states {
            let url = site.url(&format!("/{state}.html"));
            navigate(&session, &url)?;
            let nodes = session
                .ax_inventory()
                .map_err(|e| format!("{state} ax inventory: {e}"))?;
            let mut measured_rows = Vec::new();
            for row in rows.iter().filter(|row| row.state == *state) {
                let matched = matches_over(&row.locator, &nodes)
                    .map_err(|e| format!("{state} / {}: {e}", row.locator))?;
                let mut measured = Vec::new();
                for one in matched {
                    let signature = signature_of(&session, browser.class, one.backend)?;
                    measured.push(Measured {
                        backend: one.backend,
                        role: one.role,
                        name: one.name,
                        signature,
                    });
                }
                measured_rows.push((row.locator.clone(), row.gate, measured));
            }
            if state == "exotic-roles" {
                roles_by_testid = exotic_emissions(&session, browser.class, &nodes)?;
            }
            per_state.push((state.clone(), measured_rows));
        }
        let teardown = lab.driver.close();
        let release = lab.grant.release(&mut |_| {});
        let scope = lab.scope.clone();
        println!(
            "  {} teardown: close {} ms graceful={}, exit {:?}",
            browser.word(),
            teardown.close.close_ms,
            teardown.close.graceful,
            teardown.exit
        );
        release.map_err(|e| format!("the release: {e}"))?;
        if scope.exists() {
            return Err(format!("scope {} outlived the release", scope.display()));
        }
        no_processes(&browser.pattern())?;
        Ok(Leg {
            per_state,
            roles_by_testid,
        })
    })();
    println!(
        "  {} {} measured in {} ms",
        browser.word(),
        browser.binary.display(),
        started.elapsed().as_millis()
    );
    let _ = fs::remove_dir_all(&dir);
    driven
}

/// Navigate to `url` and await its load event.
fn navigate(session: &Session, url: &str) -> Result<(), String> {
    let loads = session.subscribe("Page.loadEventFired");
    session
        .call("Page.navigate", json!({ "url": url }))
        .map_err(|e| format!("Page.navigate {url}: {e}"))?;
    loads
        .recv_timeout(Duration::from_secs(10))
        .map_err(|_| format!("no Page.loadEventFired for {url} within 10 s"))?;
    Ok(())
}

/// One matched element's DOM signature: tag, data-testid, trimmed
/// text. An unreadable signature is an error, never a comparable
/// string: two identical failures would pass the gate vacuously.
fn signature_of(session: &Session, class: Class, backend: i64) -> Result<String, String> {
    // lightpanda's backend id is its DOM node id; chromium's resolves
    // through the object the backend id names.
    let resolved = session.call(
        "DOM.resolveNode",
        match class {
            Class::Light => json!({ "nodeId": backend }),
            _ => json!({ "backendNodeId": backend }),
        },
    );
    let resolved = resolved.map_err(|e| format!("resolveNode of backend {backend}: {e}"))?;
    let object = resolved
        .pointer("/object/objectId")
        .and_then(Json::as_str)
        .ok_or_else(|| format!("backend {backend} resolved to no object"))?
        .to_owned();
    let out = session
        .call(
            "Runtime.callFunctionOn",
            json!({
                // A non-element node (the tree's root answers as the
                // document) has no tag; it signs as `#node` so the
                // read always answers and genuine errors stay errors.
                "functionDeclaration": "function(){var e=this;return JSON.stringify(\
                 [e.tagName?e.tagName.toLowerCase():'#node', \
                 e.getAttribute?e.getAttribute('data-testid'):null, \
                 (e.textContent||'').trim()])}",
                "objectId": object,
                "returnByValue": true,
            }),
        )
        .map_err(|e| format!("the signature read of backend {backend}: {e}"))?;
    let parts = out
        .pointer("/result/value")
        .and_then(Json::as_str)
        .and_then(|text| serde_json::from_str::<Vec<Option<String>>>(text).ok())
        .ok_or_else(|| format!("the signature read of backend {backend} answered {out}"))?;
    if parts.len() != 3 {
        return Err(format!(
            "the signature read of backend {backend} answered {parts:?}"
        ));
    }
    // A null part is an absent attribute; it prints as `-` so the
    // signature stays one comparable string.
    Ok(parts
        .iter()
        .map(|part| part.as_deref().unwrap_or("-"))
        .collect::<Vec<_>>()
        .join("|"))
}

/// The exotic page's emitted roles: every element carrying an exotic
/// data-testid, keyed by that testid, with its AX node's emitted role.
fn exotic_emissions(
    session: &Session,
    class: Class,
    nodes: &[webprobe_driver::protocol::accessibility::AxNode],
) -> Result<BTreeMap<String, String>, String> {
    let mut emissions = BTreeMap::new();
    for node in nodes {
        if node.ignored {
            continue;
        }
        let Some(backend) = node.backend_dom_node_id else {
            continue;
        };
        let signature = signature_of(session, class, backend)?;
        let Some(testid) = signature.split('|').nth(1) else {
            continue;
        };
        if !testid.starts_with("exotic-") {
            continue;
        }
        let role = node
            .role
            .as_ref()
            .and_then(|role| role.value.as_ref())
            .and_then(Json::as_str)
            .unwrap_or("<no role>")
            .to_owned();
        emissions.insert(testid.to_owned(), role);
    }
    if emissions.is_empty() {
        return Err("the exotic page answered no exotic-testid element".to_owned());
    }
    Ok(emissions)
}

/// The difference between two match lists, `None` when aligned: same
/// count, order, role, computed name and signature at every position.
/// Backend ids are per-session and never compared across classes.
fn list_difference(light: &[Measured], full: &[Measured]) -> Option<String> {
    if light.len() != full.len() {
        return Some(format!(
            "light matched {}, full matched {}",
            light.len(),
            full.len()
        ));
    }
    for (at, (one, other)) in light.iter().zip(full.iter()).enumerate() {
        if one.role != other.role || one.name != other.name || one.signature != other.signature {
            return Some(format!(
                "match #{} differs: light ({}, {:?}, {}) vs full ({}, {:?}, {})",
                at + 1,
                one.role,
                one.name,
                one.signature,
                other.role,
                other.name,
                other.signature
            ));
        }
    }
    None
}

/// One side's match list, one verdict line per match.
fn print_matches(state: &str, locator: &str, class: &str, matches: &[Measured]) {
    println!("  {state} / {locator} [{class}]: {} matches", matches.len());
    for (at, one) in matches.iter().enumerate() {
        println!(
            "    #{} backend={} role={} name={:?} sig={}",
            at + 1,
            one.backend,
            one.role,
            one.name,
            one.signature
        );
    }
}
