//! A page scripted for a case: what each probe finds, in order, and
//! what the pass did to it.

use webprobe_solver::{Found, Site, Solution, Stop, Task};

/// The page's own failure, or the stop the pass raised.
#[derive(Debug)]
pub enum Fault {
    Stop(Stop),
    Page(String),
}

impl From<Stop> for Fault {
    fn from(stop: Stop) -> Self {
        Fault::Stop(stop)
    }
}

/// A page whose probes are scripted. The last entry repeats once the
/// ones before it are used, so a page can be made to keep asking.
#[derive(Default)]
pub struct FakePage {
    pub probes: Vec<Option<Found>>,
    pub applied: Vec<(Task, Solution)>,
    pub reloads: usize,
    pub probed: usize,
}

impl Site for FakePage {
    type Error = Fault;

    fn probe(&mut self) -> Result<Option<Found>, Fault> {
        // An unscripted page answers nothing for every probe: a case
        // would pass for that alone, so it is a fault of the case.
        let Some(first) = self.probes.first() else {
            return Err(Fault::Page("the scripted page has no probe".to_owned()));
        };
        self.probed += 1;
        if self.probes.len() > 1 {
            Ok(self.probes.remove(0))
        } else {
            Ok(first.clone())
        }
    }

    fn challenge_task(&mut self, found: &Found, proxy: &str) -> Result<Task, Fault> {
        Ok(Task::CloudflareChallenge {
            website_url: found.url.clone(),
            proxy: proxy.to_owned(),
            user_agent: None,
        })
    }

    fn apply(&mut self, task: &Task, solution: &Solution) -> Result<String, Fault> {
        self.applied.push((task.clone(), solution.clone()));
        Ok(String::new())
    }

    fn reload(&mut self) -> Result<(), Fault> {
        self.reloads += 1;
        Ok(())
    }
}

/// A Cloudflare challenge page at `url`.
pub fn challenge(url: &str) -> Option<Found> {
    Some(Found::new(
        url,
        webprobe_solver::Kind::CloudflareChallenge,
        "",
    ))
}

/// A shown, unanswered widget of `kind` on the real page at `url`.
pub fn widget(url: &str, kind: webprobe_solver::Kind, sitekey: &str) -> Option<Found> {
    Some(Found::new(url, kind, sitekey))
}

/// A page with no challenge.
pub fn clear() -> Option<Found> {
    None
}
