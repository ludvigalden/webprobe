//! `--attach` against a chromium the case starts itself, played as a
//! signed-in person's: a signed-in tab, a popup that tab opened and a
//! cookie, all of which must stand unchanged after every run, with the
//! browser alive.

use std::cell::Cell;
use std::collections::BTreeSet;
use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};
use std::{fs, thread};

use serde_json::{Value, json};
use webprobe_driver::{Event, Transport};

use crate::{Browser, browsers_home, live_of, run_record, spawn_live};

/// The person's session cookie: no byte a run writes may hold it.
const COOKIE: &str = "PERSON-SESSION-COOKIE-0001";
/// The person's own download folder, under the case's.
const FILES: &str = "Downloads";
const CALL: Duration = Duration::from_secs(10);
const UP: Duration = Duration::from_secs(30);
/// The same for what a run does, which may first wait for its turn.
const TURN: Duration = Duration::from_secs(150);
/// The permission `--attach` needs beside it.
const ALLOW: &str = "WEBPROBE_ALLOW_ATTACH";

/// The site: `/login` signs in, every page says whether the request was
/// signed in, and its buttons open popups with and without an opener, a
/// moment after the click, so one is still open while a later step holds.
struct Site {
    url: String,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Site {
    fn serve() -> Result<Self, String> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).map_err(|e| e.to_string())?;
        let port = listener.local_addr().map_err(|e| e.to_string())?.port();
        listener.set_nonblocking(true).map_err(|e| e.to_string())?;
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let thread = thread::spawn(move || {
            while !flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    // A thread each: chromium opens a connection ahead
                    // of need and sends nothing on it.
                    Ok((stream, _)) => {
                        thread::spawn(move || answer(stream));
                    }
                    Err(_) => thread::sleep(Duration::from_millis(20)),
                }
            }
        });
        Ok(Self {
            url: format!("http://127.0.0.1:{port}"),
            stop,
            thread: Some(thread),
        })
    }
}

impl Drop for Site {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn answer(mut stream: TcpStream) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut request = [0u8; 4096];
    let read = stream.read(&mut request).unwrap_or(0);
    // A connection opened ahead of need and never used: an answer on it
    // would meet a later request as its own.
    if read == 0 {
        return;
    }
    let text = String::from_utf8_lossy(&request[..read]);
    let who = if text.contains(COOKIE) {
        "signed in"
    } else {
        "anonymous"
    };
    // A file, sent slowly: `/file`, or `/file/NAME/SECONDS-TO-ANSWER/PARTS`,
    // a part a second.
    if let Some(asked) = text.strip_prefix("GET /file") {
        let asked = asked.split(' ').next().unwrap_or_default();
        let mut asked = asked.split('/').skip(1);
        let name = asked.next().unwrap_or("report.bin");
        let mut number = |or| {
            asked
                .next()
                .and_then(|text| text.parse().ok())
                .unwrap_or(or)
        };
        let (wait, parts) = (number(0), number(3));
        thread::sleep(Duration::from_secs(wait));
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\
             Content-Disposition: attachment; filename=\"{name}\"\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n",
            parts * 1000
        );
        let _ = stream.write_all(head.as_bytes());
        for _ in 0..parts {
            if stream.write_all(&[b'x'; 1000]).is_err() {
                return;
            }
            thread::sleep(Duration::from_secs(1));
        }
        return;
    }
    // Wherever the address asks to be sent on to.
    if let Some(to) = text.strip_prefix("GET /to?") {
        let to = to.split_whitespace().next().unwrap_or_default();
        let _ = stream.write_all(
            format!(
                "HTTP/1.1 302 Found\r\nLocation: {to}\r\nContent-Length: 0\r\n\
                 Connection: close\r\n\r\n"
            )
            .as_bytes(),
        );
        return;
    }
    let port = stream.local_addr().map_or(0, |at| at.port());
    // A page around one of another site.
    if text.starts_with("GET /around") {
        let body = format!(
            "<!doctype html><title>around</title><div style=\"height:1500px\"></div>\
             <iframe id=\"abroad\" src=\"http://localhost:{port}/run\"></iframe>"
        );
        let _ = stream.write_all(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\
                 Connection: close\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        );
        return;
    }
    let set = if text.starts_with("GET /login") {
        format!("Set-Cookie: sid={COOKIE}; Path=/; HttpOnly\r\n")
    } else {
        String::new()
    };
    let body = format!(
        "<!doctype html><title>site</title><h1>{who}</h1>\
         <script>const later=(to,how)=>setTimeout(()=>window.open(to,'_blank',how||''),700)</script>\
         <button id=\"open\" onclick=\"later('/opened')\">open</button>\
         <button id=\"bare\" onclick=\"later('/bare','noopener')\">bare</button>\
         <a id=\"file\" href=\"/file\">file</a>\
         <a id=\"tab\" target=\"_blank\" href=\"/file/tab.bin/0/1\">tab</a>\
         <a id=\"framed\" target=\"in\" href=\"/file/framed.bin/32/1\">framed</a><iframe name=\"in\"></iframe>\
         <a id=\"forged\" download href=\"/file\"><i id=\"forge\">forge</i></a>\
         <a id=\"late\" download href=\"/file/late.bin/3/1\">late</a>\
         <a id=\"mid\" download href=\"/file/mid.bin/0/2\">mid</a>\
         <a id=\"own\" download href=\"/file/own.bin/1/3\">own</a>\
         <a id=\"sent\" download href=\"/to?/file/sent.bin/1/1\">sent</a>\
         <a id=\"away\" download href=\"/to?http://localhost:{port}/file/away.bin/1/1\">away</a>\
         <a id=\"endless\" download href=\"/file/endless.bin/0/60\">endless</a>\
         <a id=\"login\" download href=\"/to?http://localhost:{port}/signin\">login</a>\
         <a download href=\"/file/box.bin/0/1\"><input id=\"box\" type=\"checkbox\"></a>\
         <button id=\"made\" onclick=\"const a=document.createElement('a');a.download='made.txt';\
         a.href=window.URL.createObjectURL(new Blob(['made']));a.click()\">made</button>\
         <button id=\"loose\" onclick=\"const a=document.createElement('a');a.download='';\
         a.href='/file/again.bin/1/1';a.click()\">loose</button>\
         <a id=\"again\" download href=\"/file/again.bin/1/1\">again</a>\
         <button id=\"hash\" onclick=\"history.pushState(1,'','#a');history.back()\">hash</button>\
         <a id=\"slow\" download href=\"/file/slow.bin/32/1\">slow</a>\
         <a id=\"kept\" download href=\"/file/never.bin/0/1\" \
            onclick=\"event.preventDefault()\">kept</a>\
         <input id=\"draft\"><script>if(location.pathname==='/ask')onbeforeunload=e=>{{e.preventDefault();\
         localStorage.left='1';return 'stay?'}}</script>"
    );
    let _ = stream.write_all(
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n{set}Cache-Control: no-store\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .as_bytes(),
    );
}

/// The person's browser, and the case's own connection to it.
struct Person {
    child: Child,
    endpoint: String,
    transport: Transport,
    /// The signed-in tab.
    tab: String,
    /// The browser's word of each new page.
    created: Receiver<Event>,
    popups: Cell<usize>,
}

impl Person {
    fn start(browser: &Browser, dir: &Path, site: &Site) -> Result<Self, String> {
        let profile = dir.join("person");
        fs::create_dir_all(&profile).map_err(|e| e.to_string())?;
        // The folder its downloads go to, as for any person.
        fs::create_dir_all(dir.join(FILES)).map_err(|e| e.to_string())?;
        let mut child = Command::new(&browser.binary)
            .env("HOME", dir)
            .args([
                "--headless=new",
                "--no-sandbox",
                "--no-first-run",
                "--remote-debugging-port=0",
            ])
            .arg(format!("--user-data-dir={}", profile.display()))
            .arg("about:blank")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .map_err(|e| format!("the person's browser: {e}"))?;
        let connected = (|| {
            let (endpoint, socket) = endpoint(&profile)?;
            let address = endpoint.parse().map_err(|e| format!("{endpoint}: {e}"))?;
            let transport = Transport::connect(&socket, address)
                .map_err(|e| format!("the person's socket: {e}"))?;
            Ok::<_, String>((endpoint, transport))
        })();
        let (endpoint, transport) = match connected {
            Ok(connected) => connected,
            Err(why) => {
                end(&mut child);
                return Err(why);
            }
        };
        let created = transport.subscribe("Target.targetCreated");
        let mut person = Self {
            child,
            endpoint,
            transport,
            tab: String::new(),
            created,
            popups: Cell::new(0),
        };
        person.call("Target.setDiscoverTargets", json!({ "discover": true }))?;
        let opened = person.call(
            "Target.createTarget",
            json!({ "url": format!("{}/login", site.url) }),
        )?;
        person.tab = text(&opened, "/targetId")?;
        person.until(|person| Ok(person.cookies()?.contains(COOKIE)))?;
        person.open("/mine")?;
        Ok(person)
    }

    fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        self.transport
            .call(method, params, None, CALL)
            .map_err(|e| format!("the person's {method}: {e}"))
    }

    /// The signed-in tab opens a popup, as the person would, and leaves
    /// it open.
    fn open(&self, path: &str) -> Result<(), String> {
        let session = text(
            &self.call(
                "Target.attachToTarget",
                json!({ "targetId": self.tab, "flatten": true }),
            )?,
            "/sessionId",
        )?;
        self.transport
            .call(
                "Runtime.evaluate",
                json!({ "expression": format!("void window.open('{path}')"), "userGesture": true }),
                Some(&session),
                CALL,
            )
            .map_err(|e| format!("the person's popup: {e}"))?;
        self.call("Target.detachFromTarget", json!({ "sessionId": session }))?;
        self.until(|person| Ok(person.pages()?.iter().any(|(_, url)| url.ends_with(path))))
    }

    /// What `expression` is in the tab `target`.
    fn asks(&self, target: &str, expression: &str) -> Result<Value, String> {
        let attach = json!({ "targetId": target, "flatten": true });
        let session = text(&self.call("Target.attachToTarget", attach)?, "/sessionId")?;
        let asked = json!({ "expression": expression, "returnByValue": true });
        let answer = self
            .transport
            .call("Runtime.evaluate", asked, Some(&session), CALL)
            .map_err(|e| format!("the person's tab: {e}"))?;
        self.call("Target.detachFromTarget", json!({ "sessionId": session }))?;
        Ok(answer.pointer("/result/value").cloned().unwrap_or_default())
    }

    /// The person clicks the first `selector` of the signed-in tab.
    fn click(&self, selector: &str) -> Result<(), String> {
        let session = text(
            &self.call(
                "Target.attachToTarget",
                json!({ "targetId": self.tab, "flatten": true }),
            )?,
            "/sessionId",
        )?;
        self.transport
            .call(
                "Runtime.evaluate",
                json!({
                    "expression": format!("document.querySelector('{selector}').click()"),
                    "userGesture": true,
                }),
                Some(&session),
                CALL,
            )
            .map_err(|e| format!("the person's click: {e}"))?;
        self.call("Target.detachFromTarget", json!({ "sessionId": session }))
            .map(|_| ())
    }

    /// Every page open, by target id and address.
    fn pages(&self) -> Result<BTreeSet<(String, String)>, String> {
        let targets = self.call("Target.getTargets", json!({}))?;
        Ok(targets
            .get("targetInfos")
            .and_then(Value::as_array)
            .ok_or("the browser listed no targets")?
            .iter()
            .filter(|info| info.get("type").and_then(Value::as_str) == Some("page"))
            .filter_map(|info| {
                Some((
                    info.get("targetId")?.as_str()?.to_owned(),
                    info.get("url")?.as_str()?.to_owned(),
                ))
            })
            .collect())
    }

    fn cookies(&self) -> Result<String, String> {
        Ok(self.call("Storage.getCookies", json!({}))?.to_string())
    }

    /// How many pages the pages of runs have opened since the last
    /// [`Self::state`]: one may be closed before a look finds it.
    fn popups(&self) -> usize {
        let theirs = self.created.try_iter().filter(|event| {
            let info = |key: &str| event.params.pointer(&format!("/targetInfo/{key}"));
            info("type") == Some(&json!("page"))
                && info("openerId").is_some_and(|opener| *opener != json!(self.tab))
        });
        self.popups.set(self.popups.get() + theirs.count());
        self.popups.get()
    }

    fn until(&self, holds: impl Fn(&Self) -> Result<bool, String>) -> Result<(), String> {
        let started = Instant::now();
        while !holds(self)? {
            if started.elapsed() > TURN {
                return Err("the person's browser never got there".to_owned());
            }
            thread::sleep(Duration::from_millis(50));
        }
        Ok(())
    }

    /// What must stand after a run: the pages and the cookies.
    fn state(&self) -> Result<(BTreeSet<(String, String)>, String), String> {
        self.popups();
        self.popups.set(0);
        Ok((self.pages()?, self.cookies()?))
    }

    /// The browser is up and holds exactly `before`.
    fn stands(
        &mut self,
        before: &(BTreeSet<(String, String)>, String),
        after: &str,
    ) -> Result<(), String> {
        if let Some(status) = self.child.try_wait().map_err(|e| e.to_string())? {
            return Err(format!("{after}: the person's browser ended with {status}"));
        }
        let now = self.state()?;
        if now.0 != before.0 {
            return Err(format!(
                "{after}: the pages are {:?}, not {:?}",
                now.0, before.0
            ));
        }
        if now.1 != before.1 {
            return Err(format!("{after}: the person's cookies changed"));
        }
        Ok(())
    }
}

impl Drop for Person {
    fn drop(&mut self) {
        end(&mut self.child);
    }
}

/// End the case's own browser, the whole of its process group.
fn end(child: &mut Child) {
    if let Ok(group) = libc::pid_t::try_from(child.id()) {
        // SAFETY: killpg only reads its arguments; the group is the
        // child's own, made at its spawn.
        unsafe { libc::killpg(group, libc::SIGKILL) };
    }
    let _ = child.wait();
}

/// The browser's address and socket, from the file it writes when up.
fn endpoint(profile: &Path) -> Result<(String, String), String> {
    let file = profile.join("DevToolsActivePort");
    let started = Instant::now();
    loop {
        if let Ok(text) = fs::read_to_string(&file)
            && let Some((port, path)) = text.split_once('\n')
            && !path.is_empty()
        {
            let endpoint = format!("127.0.0.1:{port}");
            let socket = format!("ws://{endpoint}{}", path.trim());
            return Ok((endpoint, socket));
        }
        if started.elapsed() > UP {
            return Err("the person's browser never named its port".to_owned());
        }
        thread::sleep(Duration::from_millis(50));
    }
}

fn text(value: &Value, at: &str) -> Result<String, String> {
    value
        .pointer(at)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| format!("{value} names no {at}"))
}

/// One webprobe against the person's browser.
struct Tool<'a> {
    binary: &'a str,
    state: PathBuf,
}

impl Tool<'_> {
    fn command(&self, verb: &str, args: &[&str]) -> Result<Command, String> {
        fs::create_dir_all(&self.state).map_err(|e| e.to_string())?;
        let mut command = Command::new(self.binary);
        command
            .arg(verb)
            .args(args)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", std::env::var_os("HOME").ok_or("HOME is not set")?)
            .env("XDG_STATE_HOME", &self.state)
            .env("WEBPROBE_BROWSERS_HOME", browsers_home()?)
            .env(ALLOW, "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        Ok(command)
    }

    /// Run `command` over `input` to its end: the exit and both streams.
    fn end(&self, command: Command, input: &str) -> Result<(Option<i32>, String), String> {
        let (exit, stdout, stderr) = spawn_live(command, input)?.finish()?;
        Ok((exit, format!("{stdout}{stderr}")))
    }

    /// No file any run wrote, and nothing it said, holds the cookie.
    fn kept_nothing(&self, said: &str) -> Result<(), String> {
        fn scan(dir: &Path) -> Result<usize, String> {
            let mut files = 0;
            for entry in fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
                let path = entry.map_err(|e| e.to_string())?.path();
                if path.is_dir() {
                    files += scan(&path)?;
                } else if let Ok(bytes) = fs::read(&path) {
                    files += 1;
                    if bytes
                        .windows(COOKIE.len())
                        .any(|at| at == COOKIE.as_bytes())
                    {
                        return Err(format!("{} holds the person's cookie", path.display()));
                    }
                }
            }
            Ok(files)
        }
        if said.contains(COOKIE) {
            return Err("the run printed the person's cookie".to_owned());
        }
        if scan(&self.state)? == 0 {
            return Err("no file was written, so the scan proves nothing".to_owned());
        }
        Ok(())
    }
}

/// A document of class full around `header` and `body`.
fn document(header: &str, body: &str) -> String {
    format!("probe \"attached\" {{\n    class full\n    {header}\n    {body}\n}}\n")
}

fn page(site: &Site, steps: &str) -> String {
    format!("page {{\n goto \"{}/run\"\n {steps}\n }}", site.url)
}

const SIGNED_IN: &str = "text \"css=h1\" as=who\n expect \"${who}\" eq \"signed in\"";

/// What the browser would ask on a tab nobody sees is answered at once, by
/// webprobe: a headless browser refuses by itself.
const ASKED: &str = "eval \"Promise.race([new Promise(r => navigator.geolocation.getCurrentPosition(\
                     () => r('place'), e => r('refused ' + e.code + /native/.test(navigator.geolocation.getCurrentPosition)))), \
                     new Promise(r => setTimeout(() => r('open'), 3000))]).then(place => new Promise(r => \
                     navigator.webkitGetUserMedia({audio: true}, () => r('heard'), e => r(place + e.name))))\" \
                     as=place reason=\"the page asks where it is\"\n \
                     expect \"${place}\" eq \"refused 1falseNotAllowedError\"";

/// A run in the person's browser: signed in as they are, its named
/// context apart from them, its own popups closed, theirs left, and a
/// popup the person opens while it runs left too.
pub(super) fn run(binary: &str, browser: &Browser, dir: &Path) -> Result<(), String> {
    let site = Site::serve()?;
    let mut person = Person::start(browser, dir, &site)?;
    let tool = Tool {
        binary,
        state: dir.join("state"),
    };
    let steps = format!(
        "{SIGNED_IN}\n {ASKED}\n eval \"document.visibilityState + document.hasFocus()\" as=awake \
         reason=\"behind the person's tab\"\n expect \"${{awake}}\" eq \"visibletrue\"\n \
         click \"css=#open\"\n \
         eval \"new Promise(r => setTimeout(() => r(1), 1500))\" as=first reason=\"it opens\"\n \
         click \"css=#bare\"\n \
         eval \"new Promise(r => setTimeout(() => r(1), 4000))\" as=held reason=\"the person's turn\"\n \
         screenshot as=shot scope=viewport"
    );
    let apart = format!(
        "context \"apart\" {{\n page {{\n goto \"{}/run\"\n text \"css=h1\" as=other\n \
         expect \"${{other}}\" eq \"anonymous\"\n }}\n }}",
        site.url
    );
    let doc = document("", &format!("{}\n {apart}", page(&site, &steps)));
    let endpoint = person.endpoint.clone();
    let mut before = person.state()?;
    let live = spawn_live(
        tool.command("run", &["--attach", &endpoint, "--format", "text"])?,
        &doc,
    )?;
    // The run closes each popup of its page as it opens: now the person
    // opens one.
    person.until(|person| Ok(person.popups() == 2))?;
    person.open("/meanwhile")?;
    before.0.extend(
        person
            .pages()?
            .into_iter()
            .filter(|(_, url)| url.ends_with("/meanwhile")),
    );
    let (exit, stdout, stderr) = live.finish()?;
    if exit != Some(0) {
        return Err(format!("exit {exit:?}: {stdout}{stderr}"));
    }
    if !stdout.contains("attached-browser") {
        return Err(format!("the limits do not name the browser: {stdout}"));
    }
    person.stands(&before, "the run")?;
    tool.kept_nothing(&format!("{stdout}{stderr}"))?;
    let record = run_record(&tool.state)?;
    for (at, want) in [
        ("/browser/source", json!("attached")),
        ("/browser/path", Value::Null),
        ("/browser/launch/pid", Value::Null),
        ("/browser/launch/witnessed", json!(false)),
    ] {
        if record.pointer(at) != Some(&want) {
            return Err(format!("run.json {at} is {:?}", record.pointer(at)));
        }
    }
    // A password the person's browser may have filled in is not read, by
    // `value` or by a list's field; the text field beside it is.
    let filled = "eval \"document.body.insertAdjacentHTML('beforeend', '<form><input id=n value=plain><input id=p type=password value=hunter2hunter2></form><x-pw id=x></x-pw>'); \
                  Object.defineProperty(document.getElementById('x'), 'type', {value: 'password'}); \
                  Object.defineProperty(document.getElementById('x'), 'value', {value: 'hunter2hunter2'}); \
                  document.getElementById('x').setAttribute('value', 'hunter2hunter2'); 1\" \
                  as=laid reason=\"a sign-in form\"\n expect \"${laid}\" eq 1\n value \"css=#n\" as=name\n";
    for read in [
        "value \"css=#p\" as=secret",
        "list \"css=form\" as=rows {\n field \"word\" value of=\"css=#p\"\n }",
        "attr \"css=#p\" \"value\" as=secret",
        "value \"css=#x\" as=secret",
        "attr \"css=#x\" \"value\" as=secret",
        "list \"css=body\" as=rows { field \"w\" attr \"value\" of=\"css=#x\"; }",
    ] {
        let doc = document("", &page(&site, &format!("{filled} {read}")));
        let command = tool.command("run", &["--attach", &endpoint, "--format", "text"])?;
        let (exit, said) = tool.end(command, &doc)?;
        if exit == Some(0) || !said.contains("password field") || said.contains("hunter2") {
            return Err(format!("{read}: exit {exit:?}: {said}"));
        }
    }
    Ok(())
}

/// The names in a folder, in order.
fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .map(|entries| {
            entries
                .flatten()
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

/// The folder of the one run there has been.
fn run_folder(state: &Path) -> Result<PathBuf, String> {
    let runs = state.join("webprobe").join("runs");
    match names(&runs).as_slice() {
        [run] => Ok(runs.join(run)),
        other => Err(format!("the runs are {other:?}")),
    }
}

/// The files a run's pages save end up with the run, by a `download` step
/// and without one, from the browser's own context and from another; what
/// the person downloads meanwhile stays in their folder.
pub(super) fn files(binary: &str, browser: &Browser, dir: &Path) -> Result<(), String> {
    let site = Site::serve()?;
    let mut person = Person::start(browser, dir, &site)?;
    let folder = dir.join(FILES);
    let tool = Tool {
        binary,
        state: dir.join("state"),
    };
    let endpoint = person.endpoint.clone();
    let before = person.state()?;
    let take = "download as=kept {\n click \"css=#file\"\n }\n \
                expect \"${kept}\" contains \"downloads/report\"";
    let steps = format!(
        "{}\n context \"apart\" {{\n page {{\n goto \"{}/run\"\n click \"css=#file\"\n }}\n }}",
        page(&site, &format!("{take}\n click \"css=#file\"")),
        site.url
    );
    let live = spawn_live(
        tool.command("run", &["--attach", &endpoint, "--format", "text"])?,
        &document("", &steps),
    )?;
    // The person saves the same file while the run saves its own.
    person.until(|person| Ok(person.pages()?.iter().any(|(_, url)| url.ends_with("/run"))))?;
    person.click("a")?;
    let (exit, stdout, stderr) = live.finish()?;
    let said = format!("{stdout}{stderr}");
    if exit != Some(0) || said.matches("page/saved-file").count() != 2 {
        return Err(format!("exit {exit:?}: {said}"));
    }
    let run = run_folder(&tool.state)?;
    let kept = names(&run.join("downloads"));
    if kept != ["report (1).bin", "report (2).bin", "report.bin"] {
        return Err(format!("the run kept {kept:?}: {said}"));
    }
    for name in &kept {
        let len = fs::metadata(run.join("downloads").join(name)).map(|meta| meta.len());
        if len.as_ref().ok() != Some(&3000) {
            return Err(format!("{name} is {len:?} bytes"));
        }
    }
    let left = names(&folder);
    if left.len() != 1 || !left[0].starts_with("report") || left[0].ends_with("crdownload") {
        return Err(format!(
            "the person's folder holds {left:?}, not their one file"
        ));
    }
    // A frame of another site saves one as the page around it goes, and
    // the last step of all begins one.
    let port = site.url.rsplit(':').next().unwrap_or_default();
    let late = format!(
        "{}\n page {{\n goto \"{}/run\"\n click \"css=#file\"\n }}",
        page(
            &site,
            &format!(
                "eval \"(document.body.appendChild(document.createElement('iframe')).src = \
                 'http://localhost:{port}/file', new Promise(r => setTimeout(() => r(1), 900)))\" \
                 reason=\"frame\"\n {SIGNED_IN}"
            )
        ),
        site.url
    );
    let (exit, said) = tool.end(
        tool.command("run", &["--attach", &endpoint, "--format", "text"])?,
        &document("", &late),
    )?;
    if exit != Some(0) || said.matches("downloads/report").count() != 2 || names(&folder) != left {
        return Err(format!(
            "the late files: exit {exit:?}: {said}: {:?}",
            names(&folder)
        ));
    }
    // A file cut short, by the step's own bound: nothing stays behind.
    let cut = "download as=kept timeout-ms=1200 {\n click \"css=#file\"\n }\n expect 1 eq 1";
    let (exit, said) = tool.end(
        tool.command("run", &["--attach", &endpoint])?,
        &document("", &page(&site, cut)),
    )?;
    if exit != Some(3) || !said.contains("step-timeout") {
        return Err(format!("the cut file: exit {exit:?}: {said}"));
    }
    thread::sleep(Duration::from_secs(3));
    if names(&folder) != left {
        return Err(format!("the cut file left {:?}", names(&folder)));
    }
    person.stands(&before, "the files")
}

/// A file whose server takes its time to answer, of which the browser
/// tells nothing until then: the run waits for it, a `download` step takes
/// the one it asked for, one that turns out to be a page is not waited
/// for, and one still coming when the run's own time is up is ended.
pub(super) fn files_late(binary: &str, browser: &Browser, dir: &Path) -> Result<(), String> {
    let site = Site::serve()?;
    let person = Person::start(browser, dir, &site)?;
    let folder = dir.join(FILES);
    let tool = Tool {
        binary,
        state: dir.join("state"),
    };
    let endpoint = person.endpoint.clone();
    let own = "click \"css=#mid\"\n download as=mine {\n click \"css=#own\"\n }\n \
               expect \"${mine}\" contains \"downloads/own.bin\"";
    let clicks = |names: &[&str]| {
        let clicks: Vec<String> = names
            .iter()
            .map(|n| format!("click \"css=#{n}\""))
            .collect();
        clicks.join("\n ")
    };
    // Each case: its steps, its exit, the files the run then has, and how
    // often it says that it lacks one.
    let cases: [(&str, String, i32, &[&str], usize); 10] = [
        (
            "",
            clicks(&["late", "made"]),
            0,
            &["late.bin", "made.txt"],
            0,
        ),
        ("", clicks(&["box"]), 0, &[], 0),
        // The step ends at its default where nothing comes of its click.
        (
            "",
            "download as=none {\n click \"css=#hash\"\n }".to_owned(),
            3,
            &[],
            0,
        ),
        (
            "",
            format!(
                "download as=first {{\n click \"css=#loose\"\n }}\n eval \"new Promise(done=>setTimeout(()=>done(1),2500))\" as=x reason=\"apart\"\n expect \"${{x}}\" eq \"1\"\n {}",
                clicks(&["again"])
            ),
            0,
            &["again (1).bin", "again.bin"],
            0,
        ),
        ("", clicks(&["late"]), 0, &["late.bin"], 0),
        ("", own.to_owned(), 0, &["mid.bin", "own.bin"], 0),
        ("", clicks(&["login"]), 0, &[], 0),
        (
            "",
            clicks(&["sent", "away"]),
            0,
            &["away.bin", "sent.bin"],
            0,
        ),
        (
            "",
            "download as=late timeout-ms=1000 {\n click \"css=#late\"\n }".to_owned(),
            3,
            &["late.bin"],
            0,
        ),
        (
            "timeout run-ms=5000",
            clicks(&["kept", "endless"]),
            4,
            &[],
            1,
        ),
    ];
    for (head, steps, want, files, lacks) in cases {
        let runs = tool.state.join("webprobe").join("runs");
        let _ = fs::remove_dir_all(&runs);
        // A link that was a page after all has taken the tab there.
        let then = if steps.contains("#login") {
            "expect 1 eq 1"
        } else {
            SIGNED_IN
        };
        let steps = page(&site, &format!("{steps}\n {then}"));
        let (exit, said) = tool.end(
            tool.command("run", &["--attach", &endpoint, "--format", "text"])?,
            &document(head, &steps),
        )?;
        let kept = names(&run_folder(&tool.state)?.join("downloads"));
        let lacking = said.matches("warn   page/saved-file").count();
        if exit != Some(want) || kept != files || lacking != lacks {
            return Err(format!("{files:?}: exit {exit:?}, kept {kept:?}: {said}"));
        }
        let left = names(&folder);
        if !left.is_empty() {
            return Err(format!("{files:?}: the person's folder holds {left:?}"));
        }
    }
    // A page with a name, which its context closes, and a click that a
    // script made up, which saves nothing.
    let forge =
        "document.querySelector('#forge').dispatchEvent(new MouseEvent('click',{bubbles:false}))";
    let steps = format!("click \"css=#late\"\n eval \"{forge}\" as=x reason=\"r\"\n {SIGNED_IN}");
    let named = page(&site, &steps).replacen("page {", "page \"a\" {", 1);
    let named = document("", &format!("context {{\n {named}\n }}"));
    let args = ["--attach", &endpoint, "--format", "text"];
    let _ = fs::remove_dir_all(tool.state.join("webprobe").join("runs"));
    let (exit, said) = tool.end(tool.command("run", &args)?, &named)?;
    let kept = names(&run_folder(&tool.state)?.join("downloads"));
    if exit != Some(0) || kept != ["late.bin"] || !names(&folder).is_empty() {
        return Err(format!(
            "a named page: exit {exit:?}, kept {kept:?}: {said}"
        ));
    }
    Ok(())
}

/// A server that takes longer to answer than a step is given: a file on
/// its way has all its time, on every class.
pub(super) fn file_slow(binary: &str, browser: &Browser, dir: &Path) -> Result<(), String> {
    let site = Site::serve()?;
    let person = Person::start(browser, dir, &site)?;
    let steps = page(
        &site,
        "download as=slow {\n click \"css=#slow\"\n }\n \
         expect \"${slow}\" contains \"downloads/slow\"",
    );
    let doc = document("", &steps);
    let light = doc.replacen("class full", "class light", 1);
    // Files that come by way of a tab, and of a frame.
    let elsewhere = "download as=tab {\n click \"css=#tab\"\n }\n \
                     download as=framed {\n click \"css=#framed\"\n }\n \
                     expect \"${tab}\" contains \"downloads/tab.bin\"\n \
                     expect \"${framed}\" contains \"downloads/framed.bin\"";
    let elsewhere = document("", &page(&site, elsewhere));
    let attached = ["--attach", person.endpoint.as_str()];
    for (name, args, doc) in [
        ("attached", &attached[..], &doc),
        ("full", &[], &doc),
        ("elsewhere", &[], &elsewhere),
        ("light", &[], &light),
    ] {
        let tool = Tool {
            binary,
            state: dir.join(name),
        };
        let (exit, said) = tool.end(tool.command("run", args)?, doc)?;
        if exit != Some(0) {
            return Err(format!("{name}: exit {exit:?}: {said}"));
        }
    }
    match names(&dir.join(FILES)) {
        left if left.is_empty() => Ok(()),
        left => Err(format!("the person's folder holds {left:?}")),
    }
}

/// The person's cookies by a name that a variable or a file brings.
pub(super) fn cookie_names(binary: &str, browser: &Browser, dir: &Path) -> Result<(), String> {
    let site = Site::serve()?;
    let mut person = Person::start(browser, dir, &site)?;
    let tool = Tool {
        binary,
        state: dir.join("state"),
    };
    let endpoint = person.endpoint.clone();
    let before = person.state()?;
    let script = dir.join("names.js");
    fs::write(&script, "window.kept = document.cookie;").map_err(|e| e.to_string())?;
    let root = dir.display().to_string();
    let rooted = ["--attach", endpoint.as_str(), "--root", root.as_str()];
    let by_name = page(
        &site,
        &format!("eval \"document.${{k}}\" as=read reason=\"r\"\n {SIGNED_IN}"),
    );
    let by_file = format!(
        "context \"apart\" {{\n init-script file=\"names.js\" reason=\"r\"\n {}\n }}",
        page(&site, SIGNED_IN)
    );
    for (header, body) in [("param k \"cookie\"", by_name), ("", by_file)] {
        let (exit, said) = tool.end(tool.command("run", &rooted)?, &document(header, &body))?;
        if exit != Some(3) || !said.contains("names the page's cookies") {
            return Err(format!("{header:?}: exit {exit:?}: {said}"));
        }
    }
    person.stands(&before, "the scripts")
}

/// A frame of another origin gets keys and the pointer in a tab nobody
/// sees, which the browser draws and gives the focus only when told to.
pub(super) fn frames(binary: &str, browser: &Browser, dir: &Path) -> Result<(), String> {
    let site = Site::serve()?;
    let mut person = Person::start(browser, dir, &site)?;
    let tool = Tool {
        binary,
        state: dir.join("state"),
    };
    let before = person.state()?;
    let steps = "goto \"/around\"\n in-frame \"css=#abroad\" {\n \
         fill \"css=#draft\" \"a\"\n press \"b\" \"c\" on=\"css=#draft\"\n \
         value \"css=#draft\" as=draft\n click \"css=h1\"\n tap \"css=h1\"\n \
         hover \"css=h1\"\n }\n expect \"${draft}\" contains \"b\"\n \
         expect \"${draft}\" contains \"c\"";
    let doc = document(
        &format!("base \"{}\"", site.url),
        &format!("page {{\n {steps}\n }}"),
    );
    let (exit, said) = tool.end(tool.command("run", &["--attach", &person.endpoint])?, &doc)?;
    if exit != Some(0) || said.contains("was not seen") {
        return Err(format!("exit {exit:?}: {said}"));
    }
    person.stands(&before, "the frames")
}

/// A signal ends the run and closes its tab and the popup that tab
/// opened, and nothing else.
pub(super) fn interrupted(binary: &str, browser: &Browser, dir: &Path) -> Result<(), String> {
    let site = Site::serve()?;
    let mut person = Person::start(browser, dir, &site)?;
    let tool = Tool {
        binary,
        state: dir.join("state"),
    };
    let hold = "eval \"new Promise(r => setTimeout(() => r(1), 4500))\" reason=\"hold\" as=";
    let doc = document(
        "",
        &page(
            &site,
            &format!("click \"css=#open\"\n {hold}a\n {hold}b\n {hold}c\n {SIGNED_IN}"),
        ),
    );
    let endpoint = person.endpoint.clone();
    for (signal, want) in [
        (libc::SIGINT, 130),
        (libc::SIGTERM, 143),
        // The terminal closed.
        (libc::SIGHUP, 143),
    ] {
        let before = person.state()?;
        let live = spawn_live(tool.command("run", &["--attach", &endpoint])?, &doc)?;
        person.until(|person| Ok(person.popups() == 1))?;
        crate::signal(live.child.id(), signal)?;
        let (exit, stdout, stderr) = live.finish()?;
        if exit != Some(want) {
            return Err(format!("exit {exit:?}, not {want}: {stdout}{stderr}"));
        }
        person.stands(&before, &format!("signal {signal}"))?;
    }
    Ok(())
}

/// The person closes their browser under a run: the run says so, and
/// calls no log of the browser's its own.
pub(super) fn gone(binary: &str, browser: &Browser, dir: &Path) -> Result<(), String> {
    let site = Site::serve()?;
    let mut person = Person::start(browser, dir, &site)?;
    let tool = Tool {
        binary,
        state: dir.join("state"),
    };
    let hold = "eval \"new Promise(r => setTimeout(() => r(1), 4500))\" reason=\"hold\" as=a";
    let doc = document(
        "",
        &page(
            &site,
            &format!("click \"css=#open\"\n {hold}\n {SIGNED_IN}"),
        ),
    );
    let endpoint = person.endpoint.clone();
    let live = spawn_live(tool.command("run", &["--attach", &endpoint])?, &doc)?;
    person.until(|person| Ok(person.popups() == 1))?;
    end(&mut person.child);
    let (exit, stdout, stderr) = live.finish()?;
    let said = format!("{stdout}{stderr}");
    let fits = said.contains("backend-crashed")
        && said.contains("the attached browser was closed")
        && !said.contains("browser.log");
    if exit != Some(4) || !fits {
        return Err(format!("the browser closed: exit {exit:?}: {said}"));
    }
    Ok(())
}

/// A session in the person's browser: it runs, and every command that
/// would reach past its own tab is refused by name.
pub(super) fn session(binary: &str, browser: &Browser, dir: &Path) -> Result<(), String> {
    let site = Site::serve()?;
    let mut person = Person::start(browser, dir, &site)?;
    let tool = Tool {
        binary,
        state: dir.join("state"),
    };
    let go = format!("goto \"{}/run\"", site.url);
    let jar = json!({ "format": "webprobe-cookie-jar/1", "cookies": [] });
    let commands = [
        json!({ "type": "init", "version": 1, "class": "full" }),
        json!({ "type": "run", "kdl": format!("{go}\n{SIGNED_IN}") }),
        json!({ "type": "run", "kdl": format!("{go}\ncookies as=jar") }),
        json!({ "type": "run", "kdl": format!("allow-hosts \"127.0.0.1\"\n{go}") }),
        json!({ "type": "run", "kdl": go, "reset": true }),
        json!({ "type": "reset" }),
        json!({ "type": "op", "op": "load_cookies_json", "args": { "jar": jar } }),
        json!({ "type": "run", "kdl": SIGNED_IN.replace("who", "still") }),
        json!({ "type": "close" }),
    ];
    let input: String = commands
        .iter()
        .enumerate()
        .map(|(n, command)| {
            let mut command = command.clone();
            command["v"] = json!(1);
            command["id"] = json!(format!("c{n}"));
            format!("{command}\n")
        })
        .collect();
    let before = person.state()?;
    let endpoint = person.endpoint.clone();
    let (exit, said) = tool.end(tool.command("session", &["--attach", &endpoint])?, &input)?;
    person.stands(&before, "the session")?;
    tool.kept_nothing(&said)?;
    let lines: Vec<Value> = said
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect();
    let of = |kind: &'static str| {
        lines
            .iter()
            .filter(move |line| line.get("type").and_then(Value::as_str) == Some(kind))
    };
    let source = of("ready").find_map(|line| line.pointer("/browser/source"));
    if source != Some(&json!("attached")) {
        return Err(format!("ready names the browser {source:?}: {said}"));
    }
    let results: Vec<(&str, String)> = of("result")
        .map(|line| {
            (
                line.get("status")
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
                line.get("refusals")
                    .map(Value::to_string)
                    .unwrap_or_default(),
            )
        })
        .collect();
    let want = [
        ("pass", ""),
        ("invalid", "`cookies` would copy"),
        ("invalid", "`allow-hosts` cannot be kept"),
        ("invalid", "reset is refused under --attach"),
        ("invalid", "reset is refused under --attach"),
        ("invalid", "`load-cookies` would write"),
        ("pass", ""),
    ];
    if results.len() != want.len()
        || !results
            .iter()
            .zip(want)
            .all(|((status, why), (is, has))| *status == is && why.contains(has))
    {
        return Err(format!("exit {exit:?}, the results are {results:?}"));
    }
    Ok(())
}

/// A page left with work unsaved, about which Chrome asks in front of
/// everyone, never comes before the person, and still does what it does as
/// it is left.
pub(super) fn front(binary: &str, browser: &Browser, dir: &Path) -> Result<(), String> {
    let site = Site::serve()?;
    let mut person = Person::start(browser, dir, &site)?;
    let tool = Tool {
        binary,
        state: dir.join("state"),
    };
    let before = person.state()?;
    let mine = before.0.iter().find(|(_, url)| url.ends_with("/mine"));
    let mine = mine.ok_or("the person has no tab in front")?.0.clone();
    let turn = "wait-at-least 900 reason=\"the person's turn\"";
    let doc = page(
        &site,
        &format!(
            "goto \"{0}/ask\"\n press \"a\" on=\"css=#draft\"\n goto \"{0}/run\"\n \
             eval \"localStorage.left\" as=left reason=\"it was told\"\n \
             expect \"${{left}}\" eq \"1\"\n {turn}\n {turn}",
            site.url
        ),
    );
    let live = spawn_live(
        tool.command("run", &["--attach", &person.endpoint, "--format", "text"])?,
        &document("", &doc),
    )?;
    live.until_granted()?;
    let at = |path: &str| {
        let at = |url: &str| url == format!("{}{path}", site.url);
        person.until(|person| Ok(person.pages()?.iter().any(|(_, url)| at(url))))
    };
    at("/ask")?;
    at("/run")?;
    thread::sleep(Duration::from_millis(300));
    let seen = person.asks(&mine, "document.visibilityState")?;
    let (exit, stdout, stderr) = live.finish()?;
    if exit != Some(0) {
        return Err(format!("exit {exit:?}: {stdout}{stderr}"));
    }
    if seen != json!("visible") {
        return Err(format!(
            "the person's tab is {seen} as the run leaves a page"
        ));
    }
    person.stands(&before, "the run")
}

/// Whatever a page of the run does, it is gone after the run, and no
/// address sends a page where a tab of the person's could be closed.
pub(super) fn left(binary: &str, browser: &Browser, dir: &Path) -> Result<(), String> {
    let site = Site::serve()?;
    let mut person = Person::start(browser, dir, &site)?;
    let tool = Tool {
        binary,
        state: dir.join("state"),
    };
    let endpoint = person.endpoint.clone();
    let before = person.state()?;
    let run = |body: String| {
        let (exit, said) = tool.end(tool.command("run", &["--attach", &endpoint])?, &body)?;
        Ok::<_, String>((exit, said))
    };
    // A message longer than the socket's own default would end the
    // connection, and the page would be left.
    let long = "eval \"console.log('x'.repeat(20000000)), 1\" as=said reason=\"long\"";
    let (exit, said) = run(document("", &page(&site, &format!("{long}\n {SIGNED_IN}"))))?;
    if exit != Some(0) {
        return Err(format!("a long console line: exit {exit:?}: {said}"));
    }
    person.stands(&before, "a long console line")?;
    // Through a variable, as an address read from a page would come.
    let port = endpoint.rsplit(':').next().unwrap_or_default();
    let close = format!("json/close/{}", person.tab);
    for address in [
        format!("http://{endpoint}/{close}"),
        format!("http://localhost:{port}/{close}"),
        format!("http://user@2130706433:{port}/{close}"),
    ] {
        let steps = format!(
            "page {{\n let where \"{address}\"\n goto \"${{where}}\"\n expect \"1\" eq 1\n }}"
        );
        let (exit, said) = run(document("", &steps))?;
        person.stands(&before, &address)?;
        let refused = said.contains("host-refused") && said.contains("debugging port");
        if exit != Some(3) || !refused {
            return Err(format!("{address}: exit {exit:?}: {said}"));
        }
    }
    // A site that sends the page on to the port, as an answer or by a
    // script, and whatever the document's own routes let through.
    let on = format!("{}/to?http://{endpoint}/{close}", site.url);
    let goto = format!("page {{\n goto \"{on}\"\n expect \"1\" eq 1\n }}");
    let routed =
        format!("page {{\n route \"**\" continue\n goto \"{on}\"\n expect \"1\" eq 1\n }}");
    for steps in [goto, routed] {
        let (exit, said) = run(document("", &steps))?;
        person.stands(&before, "a redirect to the port")?;
        let refused = said.contains("host-refused") && said.contains("debugging port");
        if exit != Some(3) || !refused {
            return Err(format!("a redirect to the port: exit {exit:?}: {said}"));
        }
    }
    let script = format!(
        "eval \"setTimeout(() => location.href = '{on}', 0), 1\" as=sent reason=\"a script goes\"\n \
         wait-at-least 800 reason=\"it is on its way\""
    );
    let (exit, said) = run(document(
        "",
        &page(&site, &format!("{script}\n {SIGNED_IN}")),
    ))?;
    person.stands(&before, "a script that goes to the port")?;
    if exit == Some(0) || !said.contains("attach: refused a document request") {
        return Err(format!(
            "a script that goes to the port: exit {exit:?}: {said}"
        ));
    }
    let settings = "page {\n goto \"clearBrowserData\"\n expect \"1\" eq 1\n }";
    let (exit, said) = run(document("base \"chrome://settings\"", settings))?;
    if exit != Some(3) || !said.contains("not to chrome:") {
        return Err(format!("chrome://settings: exit {exit:?}: {said}"));
    }
    person.stands(&before, "chrome://settings")?;
    // A popup that opens after the last command of a session.
    let mut child = tool
        .command("session", &["--attach", &endpoint])?
        .spawn()
        .map_err(|e| format!("the session: {e}"))?;
    let mut stdin = child.stdin.take().ok_or("the session has no stdin")?;
    let live = live_of(child)?;
    let go = format!(
        "goto \"{}/run\"\nclick \"css=#open\"\n{SIGNED_IN}",
        site.url
    );
    for line in [
        json!({ "v": 1, "id": "c1", "type": "init", "version": 1, "class": "full" }),
        json!({ "v": 1, "id": "c2", "type": "run", "kdl": go }),
    ] {
        writeln!(stdin, "{line}").map_err(|e| e.to_string())?;
    }
    person.until(|person| Ok(person.popups() == 1))?;
    // No further command comes, and it closes all the same: until then
    // what the person types goes to it.
    person.until(|person| {
        // Theirs, and the one the session works in.
        Ok(person.pages()?.len() == before.0.len() + 1)
    })?;
    writeln!(stdin, "{}", json!({ "v": 1, "id": "c3", "type": "close" }))
        .map_err(|e| e.to_string())?;
    let (exit, stdout, stderr) = live.finish()?;
    if exit != Some(0) {
        return Err(format!("the session: exit {exit:?}: {stdout}{stderr}"));
    }
    person.stands(&before, "the session's last popup")
}

/// What is refused before anything reaches the browser, each by name.
pub(super) fn refused(binary: &str, browser: &Browser, dir: &Path) -> Result<(), String> {
    let site = Site::serve()?;
    let mut person = Person::start(browser, dir, &site)?;
    let tool = Tool {
        binary,
        state: dir.join("state"),
    };
    let endpoint = person.endpoint.clone();
    let port = endpoint.rsplit(':').next().unwrap_or_default().to_owned();
    let before = person.state()?;
    let fine = document("", &page(&site, SIGNED_IN));
    let with =
        |header: &str, step: &str| document(header, &page(&site, &format!("{step}\n {SIGNED_IN}")));
    let inside = |option: &str| {
        let page = page(&site, SIGNED_IN);
        document("", &format!("context {{\n {option}\n {page}\n }}"))
    };
    let site_url = &site.url;
    let named = |host: &str| format!("{host}:{port}");
    // Where, what else on the command line, the document, the reason.
    let on = |doc: String, why: &'static str| (endpoint.clone(), Vec::new(), doc, why);
    let flag = |flag: &'static str, value: &'static str| {
        (
            endpoint.clone(),
            vec![flag, value],
            fine.clone(),
            "cannot combine with --attach",
        )
    };
    let rows: Vec<(String, Vec<&str>, String, &str)> = vec![
        (
            named("localhost"),
            Vec::new(),
            fine.clone(),
            "not an IP address and port",
        ),
        (
            named("192.0.2.1"),
            Vec::new(),
            fine.clone(),
            "not a loopback address",
        ),
        (
            named("0.0.0.0"),
            Vec::new(),
            fine.clone(),
            "not a loopback address",
        ),
        flag("--browser-path", "/nowhere"),
        flag("--variant", "full"),
        flag("--map-host", "a.test=127.0.0.1"),
        on(
            fine.replace("class full", "class light"),
            "runs on class light",
        ),
        on(
            with("allow-hosts \"127.0.0.1\"", ""),
            "`allow-hosts` cannot be kept",
        ),
        on(
            inside("ignore-https-errors #true"),
            "`ignore-https-errors` belongs",
        ),
        on(
            inside("persistent-profile \"p\""),
            "`persistent-profile` belongs",
        ),
        on(
            inside("identity user-agent=\"Another/1.0\""),
            "`context` declares an `identity`",
        ),
        on(inside("proxy \"http://127.0.0.1:9\""), "`proxy` belongs"),
        on(with("", "cookies as=jar"), "`cookies` would copy"),
        on(with("", "clear-cookies"), "`clear-cookies` would sign"),
        on(
            with("", "click \"css=#open\" { modifiers \"Control\"; }"),
            "`click` with a modifier or the middle button",
        ),
        on(
            with("", "click \"css=#open\" button=middle"),
            "`click` with a modifier or the middle button",
        ),
        on(
            with("", "press \"Control+Enter\" on=\"css=#open\""),
            "`press` with a modifier on Enter",
        ),
        on(
            with("", "press \"Shift+Space\" on=\"css=#open\""),
            "`press` with a modifier on Enter or Space",
        ),
        on(
            with("", "press \"Control+v\" on=\"css=#open\""),
            "of a paste brings",
        ),
        on(
            with("", &format!("set-cookie \"a\" \"b\" url=\"{site_url}/\"")),
            "`set-cookie` would write",
        ),
        on(with("", "storage local as=kept"), "`storage` would copy"),
        on(
            with("", &format!("http GET \"{site_url}/x\" as=got")),
            "`http` is sent by webprobe",
        ),
        on(
            with("", "eval \"document.cookie\" as=read reason=\"r\""),
            "`eval` names the page's cookies",
        ),
        on(
            with(
                "",
                "group \"g\" {\n if \"1\" eq 1 {\n clear-cookies\n }\n }",
            ),
            "`clear-cookies` would sign",
        ),
    ];
    for (at, args, doc, why) in &rows {
        let mut line = vec!["--attach", at.as_str()];
        line.extend(args);
        let (exit, said) = tool.end(tool.command("run", &line)?, doc)?;
        if exit != Some(6) || !said.contains(why) || said.contains("lease granted") {
            return Err(format!(
                "{at} {args:?}: exit {exit:?}, want 6 and {why:?}: {said}"
            ));
        }
    }
    // Without the permission, for a run and a session alike, and with a
    // value that is not it.
    for (verb, value) in [("run", None), ("session", None), ("run", Some("0"))] {
        let mut command = tool.command(verb, &["--attach", &endpoint])?;
        command.env_remove(ALLOW);
        if let Some(value) = value {
            command.env(ALLOW, value);
        }
        let (exit, said) = tool.end(command, &fine)?;
        if exit != Some(6) || !said.contains(&format!("needs {ALLOW}=1")) {
            return Err(format!("{verb} unpermitted: exit {exit:?}: {said}"));
        }
    }
    person.stands(&before, "the refusals")
}
