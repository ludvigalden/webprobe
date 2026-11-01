//! The interpreter: one walk of the executable program over the
//! [`BrowserDriver`] trait, one record per step. A node without an
//! executor refuses the run by name; nothing is skipped, and an
//! `optional` never absorbs a refusal.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use webprobe_driver::{BrowserDriver, PageError};
use webprobe_kdl::Value as KdlValue;
use webprobe_kdl::types::{Op, Show as SchemaShow};
use webprobe_plan::{ElementKind, History, Program, Site, Step};
use webprobe_report::{
    Capture, Check, Code, Detail, Elision, Event, Expected, Limitation, NotRunCause, RunMeta, Show,
    Status, Step as Record, VerdictRecord,
};

use crate::interrupt::Shared;
use crate::{Failure, Vetted};

/// The step timeout when a step names none.
const DEFAULT_TIMEOUT_MS: u64 = 30_000;

/// A captured value: one scalar, or the rows of a list read.
#[derive(Clone, Debug)]
enum Val {
    Scalar(Scalar),
    List(Vec<Row>),
}

#[derive(Clone, Debug, PartialEq)]
enum Scalar {
    Str(String),
    Bool(bool),
    Null,
}

impl Scalar {
    fn render(&self) -> String {
        match self {
            Scalar::Str(text) => text.clone(),
            Scalar::Bool(flag) => flag.to_string(),
            Scalar::Null => "null".to_owned(),
        }
    }

    fn numeric(&self) -> Option<f64> {
        match self {
            Scalar::Str(text) => text.parse().ok(),
            Scalar::Bool(flag) => Some(f64::from(*flag as u8)),
            Scalar::Null => None,
        }
    }
}

/// One row of a captured list: a scalar, or a record of named fields.
#[derive(Clone, Debug)]
enum Row {
    Item(Scalar),
    Record(Vec<(String, String)>),
}

impl Row {
    fn render(&self) -> String {
        match self {
            Row::Item(scalar) => scalar.render(),
            Row::Record(fields) => fields
                .iter()
                .map(|(name, value)| format!("{name}={value}"))
                .collect::<Vec<_>>()
                .join(" | "),
        }
    }

    fn field(&self, name: &str) -> Option<&str> {
        match self {
            Row::Record(fields) => fields
                .iter()
                .find(|(field, _)| field == name)
                .map(|(_, value)| value.as_str()),
            Row::Item(_) => None,
        }
    }
}

/// Why a page's remaining steps did not run.
#[derive(Clone, Copy, PartialEq)]
enum Abort {
    /// A step errored; its record carries the code.
    Error,
    /// An `optional` navigation absorbed its error into warn.
    Miss,
}

/// What one step decided about its page.
enum Flow {
    Next,
    Abort(Abort),
}

/// What an execution needs from its caller.
pub(crate) struct Execution<'a> {
    pub(crate) program: &'a Program,
    pub(crate) shared: &'a Shared,
    pub(crate) runid: &'a str,
    pub(crate) class: &'a str,
    pub(crate) class_source: &'a str,
    pub(crate) queued_ms: u64,
    pub(crate) limits: Vec<Limitation>,
    /// The origins the header's `serve` records bound, name to origin,
    /// seeded before the first step.
    pub(crate) origins: Vec<(String, String)>,
}

/// Execute `execution.program` over `driver` and decide the run. The
/// walk stays between the launch proof and the teardown, so the browser
/// is torn down by the caller on every way out.
pub(crate) fn execute(
    execution: &Execution<'_>,
    driver: &mut dyn BrowserDriver,
) -> Result<Vetted, Failure> {
    let Execution {
        program,
        shared,
        runid,
        class,
        class_source,
        queued_ms,
        limits,
        origins,
    } = execution;
    let mut interp = Interp {
        shared,
        driver,
        base: program.base.clone(),
        class: (*class).to_owned(),
        report: webprobe_report::Run::new(),
        events: Vec::new(),
        vars: origins
            .iter()
            .cloned()
            .map(|(name, origin)| (name, Val::Scalar(Scalar::Str(origin))))
            .collect(),
        runid: runid.to_string(),
        class_source: (*class_source).to_owned(),
        queued_ms: *queued_ms,
        started: Instant::now(),
        executed: false,
        page_open: false,
    };
    for limit in limits {
        interp.report.declare(*limit);
    }
    interp.body(&program.body)?;
    interp.finish()
}

struct Interp<'a> {
    shared: &'a Shared,
    driver: &'a mut dyn BrowserDriver,
    base: Option<String>,
    class: String,
    report: webprobe_report::Run,
    events: Vec<Event>,
    vars: BTreeMap<String, Val>,
    runid: String,
    class_source: String,
    queued_ms: u64,
    started: Instant,
    executed: bool,
    page_open: bool,
}

impl Interp<'_> {
    fn body(&mut self, steps: &[Step]) -> Result<(), Failure> {
        for step in steps {
            self.interrupted()?;
            match step {
                Step::Context { children, .. } => self.body(children)?,
                Step::Page { .. } => self.page(step)?,
                other => {
                    self.one(other)?;
                }
            }
        }
        Ok(())
    }

    /// One page block: the target opens before its first browser step
    /// and closes after its last, so a page whose steps never reach a
    /// driver call never attaches one.
    fn page(&mut self, step: &Step) -> Result<(), Failure> {
        let Step::Page { children, .. } = step else {
            return Ok(());
        };
        let mut aborted = None;
        for child in children {
            match aborted {
                Some(reason) => self.not_run(child, reason),
                None => {
                    self.interrupted()?;
                    match self.one(child) {
                        Ok(Flow::Next) => {}
                        Ok(Flow::Abort(reason)) => aborted = Some(reason),
                        Err(failure) => {
                            self.close_page()?;
                            return Err(failure);
                        }
                    }
                }
            }
        }
        self.close_page()
    }

    /// The page's target closes at its block's end, on every way out.
    fn close_page(&mut self) -> Result<(), Failure> {
        if self.page_open {
            self.page_open = false;
            self.driver.close_page().map_err(backend_failure)?;
        }
        Ok(())
    }

    /// One step. Infrastructure failures end the run; step errors are
    /// recorded and abort their page; refusals end the run by name.
    fn one(&mut self, step: &Step) -> Result<Flow, Failure> {
        match step {
            Step::Unimplemented { name, site, detail } => {
                let form = detail
                    .as_ref()
                    .map_or_else(String::new, |detail| format!(" ({detail})"));
                Err(Failure::coded(
                    Code::DriverUnavailable,
                    format!(
                        "`{name}`{form} at line {} has no step executor yet, so no step runs",
                        site.line
                    ),
                ))
            }
            Step::Goto { .. } | Step::History { .. } | Step::WaitLoad { .. } => {
                self.ensure_open()?;
                self.navigation(step)
            }
            Step::PageRead { .. }
            | Step::ElementRead { .. }
            | Step::AttrRead { .. }
            | Step::Count { .. }
            | Step::ListRead { .. } => {
                self.ensure_open()?;
                self.read(step)
            }
            Step::Expect { .. }
            | Step::ExpectFields { .. }
            | Step::ExpectOrdered { .. }
            | Step::ExpectSameSet { .. } => self.check(step),
            Step::Context { .. } | Step::Page { .. } => Ok(Flow::Next),
        }
    }

    /// The page's target opens before its first browser-touching step,
    /// so a page whose steps never reach a driver call never attaches
    /// one.
    fn ensure_open(&mut self) -> Result<(), Failure> {
        if self.page_open {
            return Ok(());
        }
        self.driver.open_page().map_err(backend_failure)?;
        self.page_open = true;
        Ok(())
    }

    /// `goto`, `reload`, `back`, `forward` and `wait-load`.
    fn navigation(&mut self, step: &Step) -> Result<Flow, Failure> {
        let started = Instant::now();
        let info = info(step);
        let mut detail = self.detail(&info);
        let timeout = Duration::from_millis(info.timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS));
        let attempted = match step {
            Step::Goto {
                url, wait_until, ..
            } => match self.resolve_url(url) {
                Ok(url) => self.driver.goto(&url, *wait_until, timeout),
                Err(why) => {
                    return self.error_flow(detail, &info, Code::UnsetVariable, why);
                }
            },
            Step::History {
                which, wait_until, ..
            } => self.driver.history(*which, *wait_until, timeout),
            Step::WaitLoad { state, .. } => self.driver.wait_load(*state, timeout),
            _ => return Ok(Flow::Next),
        };
        match attempted {
            Ok(()) => {
                if let Step::Goto {
                    capture: Some(into),
                    ..
                } = step
                {
                    if let Ok(url) = self.driver.page_url() {
                        detail.observed = Some(url.clone());
                        detail.capture = Some(Capture::new(into.clone(), "url", false));
                        self.vars
                            .insert(into.clone(), Val::Scalar(Scalar::Str(url)));
                    }
                }
                detail.duration_ms = Some(elapsed_ms(started));
                self.record(Record::new(Status::Ok, None).with_detail(detail));
                Ok(Flow::Next)
            }
            Err(error) => self.failed(error, &info, detail, started),
        }
    }

    /// The reads: page, element, attribute, count and list.
    fn read(&mut self, step: &Step) -> Result<Flow, Failure> {
        let started = Instant::now();
        let info = info(step);
        let mut detail = self.detail(&info);
        let attempted = match step {
            Step::PageRead { title, .. } => {
                let read = if *title {
                    self.driver.page_title()
                } else {
                    self.driver.page_url()
                };
                read.map(|value| Val::Scalar(Scalar::Str(value)))
            }
            Step::ElementRead { target, kind, .. } => self
                .driver
                .read_element(target, *kind)
                .map(|value| Val::Scalar(Scalar::Str(value))),
            Step::AttrRead { target, name, .. } => self
                .driver
                .read_attr(target, name)
                .map(|value| Val::Scalar(Scalar::Str(value))),
            Step::Count { target, .. } => self
                .driver
                .count(target)
                .map(|count| Val::Scalar(Scalar::Str(count.to_string()))),
            Step::ListRead {
                target,
                fields,
                limit,
                ..
            } => {
                let wanted: Vec<webprobe_driver::ListField> = fields
                    .iter()
                    .map(|field| webprobe_driver::ListField {
                        name: field.name.clone(),
                        kind: field.kind,
                        of: field.of.clone(),
                        attr_name: field.attr_name.clone(),
                    })
                    .collect();
                self.driver.read_list(target, &wanted, *limit).map(|rows| {
                    Val::List(rows.into_iter().map(|row| list_row(&wanted, row)).collect())
                })
            }
            _ => return Ok(Flow::Next),
        };
        match attempted {
            Ok(value) => {
                detail.observed = Some(match &value {
                    Val::Scalar(scalar) => scalar.render(),
                    Val::List(rows) => rows.iter().map(Row::render).collect::<Vec<_>>().join(", "),
                });
                if let Some(into) = info.capture.as_deref() {
                    detail.capture = Some(Capture::new(into, info.name.clone(), info.secret));
                    self.vars.insert(into.to_owned(), value);
                }
                detail.duration_ms = Some(elapsed_ms(started));
                let reporting = info.show != SchemaShow::None;
                if reporting {
                    detail.show = Some(show_report(info.show));
                }
                let mut record = Record::new(Status::Ok, None).with_detail(detail);
                if reporting {
                    record = record.reporting();
                }
                self.record(record);
                Ok(Flow::Next)
            }
            Err(error) => self.failed(error, &info, detail, started),
        }
    }

    /// The checks: one record per judgement, each with its operands.
    fn check(&mut self, step: &Step) -> Result<Flow, Failure> {
        let info = info(step);
        match step {
            Step::Expect {
                actual,
                op,
                expected,
                tol,
                ..
            } => {
                let started = Instant::now();
                let operands = self.operands(actual, expected);
                let held = match operands {
                    Err(why) => Err(why),
                    Ok((Val::Scalar(actual), Val::Scalar(expected))) => {
                        compare(&actual, *op, &expected, tol.as_deref())
                    }
                    Ok((_, Val::Scalar(_))) => Err("the actual operand is a list".to_owned()),
                    Ok((_, Val::List(_))) => {
                        Err("`in` compares against a captured list".to_owned())
                    }
                };
                self.check_record(&info, started, Check::Expect, held)
            }
            Step::ExpectFields { actual, rows, .. } => {
                let records = match self.operand(actual) {
                    Ok(Val::List(rows)) => rows,
                    Ok(Val::Scalar(_)) => {
                        return self.error_flow(
                            self.detail(&info),
                            &info,
                            Code::UnsetVariable,
                            "the actual operand of `expect-fields` is not a list".to_owned(),
                        );
                    }
                    Err(why) => {
                        return self.error_flow(
                            self.detail(&info),
                            &info,
                            Code::UnsetVariable,
                            why,
                        );
                    }
                };
                for row in rows {
                    let started = Instant::now();
                    let mut row_info = info.clone();
                    row_info.label = Some(row.name.clone());
                    // The row holds when every item's field satisfies
                    // it; the first violating value is what shows.
                    let judged = (|| -> Result<Option<String>, String> {
                        let expected = self.scalar(&row.expected)?;
                        let mut violating = None;
                        for captured in &records {
                            let value = captured.field(&row.name).ok_or_else(|| {
                                format!("one record has no `{}` field this row judges", row.name)
                            })?;
                            let held = compare(
                                &Scalar::Str(value.to_owned()),
                                row.op,
                                &expected,
                                row.tol.as_deref(),
                            );
                            if !held.unwrap_or(false) {
                                violating = Some(value.to_owned());
                                break;
                            }
                        }
                        Ok(violating)
                    })();
                    let detail = self.detail(&row_info);
                    match judged {
                        Err(why) => {
                            return self.error_flow(detail, &row_info, Code::UnsetVariable, why);
                        }
                        Ok(violating) => {
                            let status = if violating.is_none() {
                                Status::Ok
                            } else {
                                Status::Fail
                            };
                            let mut detail = detail;
                            detail.observed = violating;
                            if let Ok(expected) = self.scalar(&row.expected) {
                                detail.expected = Some(Expected::new(
                                    op_spelling(row.op),
                                    expected.render(),
                                    row.tol.as_deref().map(str::to_owned),
                                ));
                            }
                            self.record(
                                Record::new(status, Some(Check::ExpectFieldsRow))
                                    .with_detail(detail)
                                    .with_duration(elapsed_ms(started)),
                            );
                        }
                    }
                }
                Ok(Flow::Next)
            }
            Step::ExpectOrdered {
                list,
                asc,
                strict,
                key,
                ..
            } => {
                let started = Instant::now();
                let detail = self.detail(&info);
                let held = match self.operand(list) {
                    Err(why) => Err(why),
                    Ok(Val::Scalar(_)) => {
                        Err("the list operand of `expect-ordered` is not a list".to_owned())
                    }
                    Ok(Val::List(rows)) => {
                        let items: Result<Vec<String>, String> = rows
                            .iter()
                            .map(|row| match key.as_deref() {
                                Some(key) => row.field(key).map(str::to_owned).ok_or_else(|| {
                                    format!("one record has no `{key}` field to order by")
                                }),
                                None => Ok(row.render()),
                            })
                            .collect();
                        items.map(|items| ordering(&items, *asc, *strict))
                    }
                };
                match held {
                    Err(why) => self.error_flow(detail, &info, Code::UnsetVariable, why),
                    Ok(held) => {
                        let status = if held { Status::Ok } else { Status::Fail };
                        self.record(
                            Record::new(status, Some(Check::ExpectOrdered))
                                .with_detail(detail)
                                .with_duration(elapsed_ms(started)),
                        );
                        Ok(Flow::Next)
                    }
                }
            }
            Step::ExpectSameSet {
                actual, expected, ..
            } => {
                let started = Instant::now();
                let detail = self.detail(&info);
                let sets = (self.operand(actual), self.operand(expected));
                let held = match sets {
                    (Ok(Val::List(actual)), Ok(Val::List(expected))) => {
                        let mut actual: Vec<String> = actual.iter().map(Row::render).collect();
                        let mut expected: Vec<String> = expected.iter().map(Row::render).collect();
                        actual.sort();
                        expected.sort();
                        Ok(actual == expected)
                    }
                    _ => Err("`expect-same-set` compares two captured lists".to_owned()),
                };
                match held {
                    Err(why) => self.error_flow(detail, &info, Code::UnsetVariable, why),
                    Ok(held) => {
                        let status = if held { Status::Ok } else { Status::Fail };
                        self.record(
                            Record::new(status, Some(Check::ExpectSameSet))
                                .with_detail(detail)
                                .with_duration(elapsed_ms(started)),
                        );
                        Ok(Flow::Next)
                    }
                }
            }
            _ => Ok(Flow::Next),
        }
    }

    /// One check's record: ok or FAIL when it judged, an error when its
    /// operands would not resolve.
    fn check_record(
        &mut self,
        info: &Info,
        started: Instant,
        check: Check,
        held: Result<bool, String>,
    ) -> Result<Flow, Failure> {
        match held {
            Err(why) => {
                let detail = self.detail(info);
                self.error_flow(detail, info, Code::UnsetVariable, why)
            }
            Ok(held) => {
                let status = if held { Status::Ok } else { Status::Fail };
                self.record(
                    Record::new(status, Some(check))
                        .with_detail(self.detail(info))
                        .with_duration(elapsed_ms(started)),
                );
                Ok(Flow::Next)
            }
        }
    }

    /// A step error: recorded, with the page's remaining steps not run.
    /// An `optional` on the step absorbs a named error into warn —
    /// never a refusal, which says the step cannot run here at all.
    fn failed(
        &mut self,
        error: PageError,
        info: &Info,
        detail: Detail,
        started: Instant,
    ) -> Result<Flow, Failure> {
        match step_error(&error) {
            None => Err(backend_failure(error)),
            Some((code, message)) => {
                if info.optional {
                    let mut detail = detail;
                    detail.observed = Some(message);
                    detail.duration_ms = Some(elapsed_ms(started));
                    let record = Record::new(Status::Warn, None)
                        .with_detail(detail)
                        .with_code(code)
                        .with_elision(Elision::OptionalMiss { code });
                    self.record(record);
                    Ok(Flow::Abort(Abort::Miss))
                } else {
                    self.error_flow(detail, info, code, message)
                }
            }
        }
    }

    /// Record an errored step and abort its page.
    fn error_flow(
        &mut self,
        detail: Detail,
        info: &Info,
        code: Code,
        message: String,
    ) -> Result<Flow, Failure> {
        let _ = info;
        let mut detail = detail;
        detail.observed = Some(message);
        self.record(
            Record::new(Status::Error, None)
                .with_detail(detail)
                .with_code(code),
        );
        Ok(Flow::Abort(Abort::Error))
    }

    /// The record of a step that never ran.
    fn not_run(&mut self, step: &Step, reason: Abort) {
        let info = info(step);
        let detail = self.detail(&info);
        let check = match step {
            Step::Expect { .. } => Some(Check::Expect),
            Step::ExpectOrdered { .. } => Some(Check::ExpectOrdered),
            Step::ExpectSameSet { .. } => Some(Check::ExpectSameSet),
            _ => None,
        };
        // A step that never ran still records a duration: zero, the
        // time it took.
        let mut record = Record::new(Status::NotRun, check)
            .with_detail(detail)
            .with_duration(0);
        if reason == Abort::Error {
            record = record.with_not_run_cause(NotRunCause::AbortedPage);
        }
        self.record(record);
    }

    fn detail(&self, info: &Info) -> Detail {
        let mut detail = Detail::default();
        detail.path = format!("page/{}:{}", info.name, info.site.line);
        detail.line = Some(info.site.line);
        detail.node = info.name.clone();
        detail.label = info.label.clone();
        detail.class = Some(self.class.clone());
        detail.started_ms = started_ms();
        detail
    }

    /// Push one record, then its event, and teach the lease that steps
    /// ran under this grant.
    fn record(&mut self, record: Record) {
        self.report.push(record);
        if !self.executed {
            self.executed = true;
            crate::interrupt::lock(self.shared).executed = true;
        }
        if let Some(last) = self.report.steps().last() {
            self.events.push(Event::step(last.clone()));
        }
    }

    fn interrupted(&self) -> Result<(), Failure> {
        crate::interrupt::lock(self.shared)
            .fault
            .take()
            .map_or(Ok(()), Err)
    }

    /// One navigation URL: a whole `${name}` reference resolves from the
    /// run's bindings — the `serve` origins among them — before the
    /// template form, whose embedded interpolation arrives with
    /// control flow.
    fn resolve_url(&self, template: &str) -> Result<String, String> {
        if let Some(name) = whole_reference(template) {
            return self.bound(name);
        }
        if template.contains("${") {
            return Err(
                "interpolation in a navigation template arrives with control flow".to_owned(),
            );
        }
        let base = match &self.base {
            Some(base) => Some(self.resolve_base(base)?),
            None => None,
        };
        resolve_url(base.as_deref(), template)
    }

    /// The header's `base`, its own whole `${name}` reference resolved.
    fn resolve_base(&self, template: &str) -> Result<String, String> {
        if let Some(name) = whole_reference(template) {
            return self.bound(name);
        }
        if template.contains("${") {
            return Err("interpolation in `base` arrives with control flow".to_owned());
        }
        Ok(template.to_owned())
    }

    /// One bound scalar by name.
    fn bound(&self, name: &str) -> Result<String, String> {
        match self.vars.get(name) {
            Some(Val::Scalar(scalar)) => Ok(scalar.render()),
            Some(Val::List(_)) => Err(format!("`${{{name}}}` is a list, not a scalar")),
            None => Err(format!(
                "`${{{name}}}` is not bound at this point in the run"
            )),
        }
    }

    /// One operand, its whole `${name}` reference resolved when it is
    /// one.
    fn operand(&self, value: &KdlValue) -> Result<Val, String> {
        match value {
            KdlValue::String(text) => {
                match whole_reference(text) {
                    Some(name) => self.vars.get(name).cloned().ok_or_else(|| {
                        format!("`${{{name}}}` was never captured by a step that ran")
                    }),
                    None if text.contains("${") => {
                        Err("interpolation inside operands arrives with control flow".to_owned())
                    }
                    None => Ok(Val::Scalar(Scalar::Str(text.clone()))),
                }
            }
            KdlValue::Number(spelled) => Ok(Val::Scalar(Scalar::Str(spelled.clone()))),
            KdlValue::Bool(flag) => Ok(Val::Scalar(Scalar::Bool(*flag))),
            KdlValue::Null => Ok(Val::Scalar(Scalar::Null)),
            _ => Err("the operand is not a scalar".to_owned()),
        }
    }

    fn scalar(&self, value: &KdlValue) -> Result<Scalar, String> {
        match self.operand(value)? {
            Val::Scalar(scalar) => Ok(scalar),
            Val::List(_) => Err("the operand is a list".to_owned()),
        }
    }

    fn operands(&mut self, actual: &KdlValue, expected: &KdlValue) -> Result<(Val, Val), String> {
        Ok((self.operand(actual)?, self.operand(expected)?))
    }

    /// The run's verdict from its records.
    fn finish(mut self) -> Result<Vetted, Failure> {
        let mut meta = RunMeta::default();
        meta.runid = self.runid.clone();
        meta.class = Some(self.class.clone());
        meta.class_source = Some(self.class_source.clone());
        meta.duration_ms = elapsed_ms(self.started);
        meta.queued_ms = self.queued_ms;
        meta.queue_outcome = Some(webprobe_report::QueueOutcome::Granted);
        let (verdict, summary) = self
            .report
            .summary(meta)
            .map_err(|why| Failure::infra(format!("the outcome model refused the run: {why}")))?;
        Ok(Vetted {
            events: std::mem::take(&mut self.events),
            verdict: VerdictRecord::from_summary(&verdict, &summary),
        })
    }
}

/// The parts of one step its record needs.
#[derive(Clone, Debug)]
struct Info {
    site: Site,
    name: String,
    label: Option<String>,
    optional: bool,
    timeout_ms: Option<u64>,
    capture: Option<String>,
    secret: bool,
    show: SchemaShow,
}

fn info(step: &Step) -> Info {
    Info {
        site: site_of(step).clone(),
        name: name_of(step).to_owned(),
        label: label_of(step).map(str::to_owned),
        optional: optional_of(step),
        timeout_ms: timeout_of(step),
        capture: capture_of(step).map(str::to_owned),
        secret: secret_of(step),
        show: show_of(step),
    }
}

fn site_of(step: &Step) -> &Site {
    match step {
        Step::Context { site, .. }
        | Step::Page { site, .. }
        | Step::Goto { site, .. }
        | Step::History { site, .. }
        | Step::WaitLoad { site, .. }
        | Step::PageRead { site, .. }
        | Step::ElementRead { site, .. }
        | Step::AttrRead { site, .. }
        | Step::ListRead { site, .. }
        | Step::Count { site, .. }
        | Step::Expect { site, .. }
        | Step::ExpectFields { site, .. }
        | Step::ExpectOrdered { site, .. }
        | Step::ExpectSameSet { site, .. }
        | Step::Unimplemented { site, .. } => site,
    }
}

fn name_of(step: &Step) -> &str {
    match step {
        Step::Context { .. } => "context",
        Step::Page { .. } => "page",
        Step::Goto { .. } => "goto",
        Step::History { which, .. } => match which {
            History::Reload => "reload",
            History::Back => "back",
            History::Forward => "forward",
        },
        Step::WaitLoad { .. } => "wait-load",
        Step::PageRead { title, .. } => {
            if *title {
                "title"
            } else {
                "url"
            }
        }
        Step::ElementRead { kind, .. } => match kind {
            ElementKind::Text => "text",
            ElementKind::Html => "html",
            ElementKind::Value => "value",
        },
        Step::AttrRead { .. } => "attr",
        Step::ListRead { .. } => "list",
        Step::Count { .. } => "count",
        Step::Expect { .. } => "expect",
        Step::ExpectFields { .. } => "expect-fields",
        Step::ExpectOrdered { .. } => "expect-ordered",
        Step::ExpectSameSet { .. } => "expect-same-set",
        Step::Unimplemented { name, .. } => name,
    }
}

fn label_of(step: &Step) -> Option<&str> {
    match step {
        Step::Goto { label, .. }
        | Step::History { label, .. }
        | Step::WaitLoad { label, .. }
        | Step::PageRead { label, .. }
        | Step::ElementRead { label, .. }
        | Step::AttrRead { label, .. }
        | Step::ListRead { label, .. }
        | Step::Count { label, .. }
        | Step::Expect { label, .. }
        | Step::ExpectFields { label, .. }
        | Step::ExpectOrdered { label, .. }
        | Step::ExpectSameSet { label, .. } => label.as_deref(),
        _ => None,
    }
}

fn optional_of(step: &Step) -> bool {
    match step {
        Step::Goto { optional, .. }
        | Step::History { optional, .. }
        | Step::WaitLoad { optional, .. }
        | Step::PageRead { optional, .. }
        | Step::ElementRead { optional, .. }
        | Step::AttrRead { optional, .. }
        | Step::ListRead { optional, .. }
        | Step::Count { optional, .. } => *optional,
        _ => false,
    }
}

fn timeout_of(step: &Step) -> Option<u64> {
    match step {
        Step::Goto { timeout_ms, .. }
        | Step::History { timeout_ms, .. }
        | Step::WaitLoad { timeout_ms, .. }
        | Step::PageRead { timeout_ms, .. }
        | Step::ElementRead { timeout_ms, .. }
        | Step::AttrRead { timeout_ms, .. }
        | Step::ListRead { timeout_ms, .. }
        | Step::Count { timeout_ms, .. } => *timeout_ms,
        _ => None,
    }
}

fn capture_of(step: &Step) -> Option<&str> {
    match step {
        Step::Goto { capture, .. }
        | Step::PageRead { capture, .. }
        | Step::ElementRead { capture, .. }
        | Step::AttrRead { capture, .. }
        | Step::ListRead { capture, .. }
        | Step::Count { capture, .. } => capture.as_deref(),
        _ => None,
    }
}

fn secret_of(step: &Step) -> bool {
    match step {
        Step::PageRead { secret, .. }
        | Step::ElementRead { secret, .. }
        | Step::AttrRead { secret, .. }
        | Step::ListRead { secret, .. }
        | Step::Count { secret, .. } => *secret,
        _ => false,
    }
}

fn show_of(step: &Step) -> SchemaShow {
    match step {
        Step::PageRead { show, .. }
        | Step::ElementRead { show, .. }
        | Step::AttrRead { show, .. }
        | Step::ListRead { show, .. }
        | Step::Count { show, .. } => *show,
        _ => SchemaShow::None,
    }
}

fn show_report(show: SchemaShow) -> Show {
    match show {
        SchemaShow::Value => Show::Value,
        SchemaShow::Json => Show::Json,
        SchemaShow::Table => Show::Table,
        SchemaShow::Path => Show::Path,
        _ => Show::None,
    }
}

/// One captured list row: the record of its fields, in their order.
fn list_row(wanted: &[webprobe_driver::ListField], cells: Vec<Option<String>>) -> Row {
    if wanted.is_empty() {
        return Row::Item(Scalar::Null);
    }
    Row::Record(
        wanted
            .iter()
            .zip(cells)
            .map(|(field, cell)| (field.name.clone(), cell.unwrap_or_default()))
            .collect(),
    )
}

/// A step error's named code, or `None` for an infrastructure failure.
/// The unsupported locator and wait forms are refusals: no executor
/// exists for them, and an `optional` may not absorb that.
fn step_error(error: &PageError) -> Option<(Code, String)> {
    let message = error.to_string();
    let code = match error {
        PageError::LocatorZero(_) => Code::LocatorZero,
        PageError::LocatorAmbiguous(_, _) => Code::LocatorAmbiguous,
        PageError::AttrAbsent(_, _) => Code::AttrAbsent,
        PageError::FieldAbsent(_, _) => Code::FieldAbsent,
        PageError::ValueAbsent(_) => Code::ValueAbsent,
        PageError::NavigationFailed(_) => Code::NavigationFailed,
        PageError::TimedOut(_, _) => Code::StepTimeout,
        PageError::Backend(_) => return None,
        PageError::LocatorUnsupported(kind) => {
            return Some((
                Code::DriverUnavailable,
                format!("the {kind} locator kind is outside the css=/testid= floor"),
            ));
        }
        PageError::WaitUnsupported(form) => {
            return Some((
                Code::DriverUnavailable,
                format!("the {form} wait form has no verified event yet"),
            ));
        }
        _ => return None,
    };
    Some((code, message))
}

fn backend_failure(error: PageError) -> Failure {
    match error {
        PageError::Backend(error) => crate::launch::driver_failure(error),
        other => Failure::infra(format!("driver: {other}")),
    }
}

/// The whole `${name}` reference a string is, or none.
fn whole_reference(text: &str) -> Option<&str> {
    let body = text.strip_prefix("${")?.strip_suffix('}')?;
    let valid = |word: &str| {
        !word.is_empty()
            && word
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    };
    valid(body).then_some(body)
}

/// Resolve one navigation URL against the header's `base`.
fn resolve_url(base: Option<&str>, template: &str) -> Result<String, String> {
    if template.contains("${") {
        return Err("interpolation in a navigation template arrives with control flow".to_owned());
    }
    let absolute = template.starts_with("http://")
        || template.starts_with("https://")
        || template.starts_with("about:")
        || template.starts_with("data:");
    if absolute {
        return Ok(template.to_owned());
    }
    let base =
        base.ok_or_else(|| format!("{template:?} is relative and the header declares no `base`"))?;
    Ok(format!(
        "{}/{}",
        base.trim_end_matches('/'),
        template.trim_start_matches('/')
    ))
}

/// Elapsed milliseconds, rounded up: a step that ran never records the
/// suspect zero.
fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_micros())
        .unwrap_or(u64::MAX)
        .div_ceil(1000)
}

fn started_ms() -> u64 {
    webprobe_lease::now_ms().unwrap_or_default()
}

/// One comparison, numeric when both operands parse as numbers.
fn compare(actual: &Scalar, op: Op, expected: &Scalar, tol: Option<&str>) -> Result<bool, String> {
    let numeric = |spelling: &str| -> Result<(f64, f64), String> {
        match (actual.numeric(), expected.numeric()) {
            (Some(left), Some(right)) => Ok((left, right)),
            _ => Err(format!("`{spelling}` compares two numbers")),
        }
    };
    Ok(match op {
        Op::Eq => match numeric("") {
            Ok((left, right)) => left == right,
            _ => actual.render() == expected.render(),
        },
        Op::Ne => !compare(actual, Op::Eq, expected, tol)?,
        Op::Lt => {
            let (left, right) = numeric("lt")?;
            left < right
        }
        Op::Le => {
            let (left, right) = numeric("le")?;
            left <= right
        }
        Op::Gt => {
            let (left, right) = numeric("gt")?;
            left > right
        }
        Op::Ge => {
            let (left, right) = numeric("ge")?;
            left >= right
        }
        Op::Approx => {
            let (left, right) = numeric("approx")?;
            let tol = tol
                .and_then(|tol| tol.parse::<f64>().ok())
                .ok_or_else(|| "`approx` needs a numeric `tol=`".to_owned())?;
            (left - right).abs() <= tol
        }
        Op::Contains => actual.render().contains(&expected.render()),
        Op::NotContains => !actual.render().contains(&expected.render()),
        Op::StartsWith => actual.render().starts_with(&expected.render()),
        Op::EndsWith => actual.render().ends_with(&expected.render()),
        Op::Matches => regex_matches(&actual.render(), &expected.render())?,
        Op::NotMatches => !regex_matches(&actual.render(), &expected.render())?,
        Op::In => return Err("`in` compares against a captured list".to_owned()),
    })
}

fn regex_matches(text: &str, pattern: &str) -> Result<bool, String> {
    regex::Regex::new(pattern).map_or_else(
        |error| Err(format!("the pattern {pattern:?} does not compile: {error}")),
        |regex| Ok(regex.is_match(text)),
    )
}

/// Whether the items hold their order, numeric when every item is one.
fn ordering(items: &[String], asc: bool, strict: bool) -> bool {
    enum Key<'a> {
        Num(f64),
        Text(&'a str),
    }
    let keys: Vec<Key> = items
        .iter()
        .map(|item| match item.parse::<f64>() {
            Ok(number) => Key::Num(number),
            Err(_) => Key::Text(item),
        })
        .collect();
    keys.windows(2).all(|pair| match (&pair[0], &pair[1]) {
        (Key::Num(left), Key::Num(right)) => {
            if asc {
                left < right || (!strict && left == right)
            } else {
                left > right || (!strict && left == right)
            }
        }
        (Key::Text(left), Key::Text(right)) => {
            if asc {
                left < right || (!strict && left == right)
            } else {
                left > right || (!strict && left == right)
            }
        }
        _ => false,
    })
}

fn op_spelling(op: Op) -> &'static str {
    match op {
        Op::Eq => "eq",
        Op::Ne => "ne",
        Op::Lt => "lt",
        Op::Le => "le",
        Op::Gt => "gt",
        Op::Ge => "ge",
        Op::Approx => "approx",
        Op::Contains => "contains",
        Op::NotContains => "not-contains",
        Op::StartsWith => "starts-with",
        Op::EndsWith => "ends-with",
        Op::Matches => "matches",
        Op::NotMatches => "not-matches",
        Op::In => "in",
    }
}
