//! Refusing runs whose records contradict themselves. A contradiction
//! means a caller bug; computing a code from it would misreport the run.

use std::collections::BTreeSet;

use crate::exit::Exit;
use crate::outcome::{Condition, Run, Status, Step, Unclassifiable};
use crate::record::{Elision, Limitation, NotRunCause, SkipReason};

pub(crate) fn check(run: &Run) -> Result<(), Unclassifiable> {
    cells(run)?;
    for (index, step) in run.steps().iter().enumerate() {
        code(index, step)?;
        elisions(index, step)?;
        not_run(run, index, step)?;
        if let Some(cell) = step.cell()
            && run
                .cells()
                .get(cell)
                .is_none_or(|cell| cell.skip_reason().is_some())
        {
            return Err(Unclassifiable::StepCell { step: index });
        }
    }
    if run.limitations().iter().any(|limit| {
        matches!(
            limit,
            Limitation::EachTruncated { items: 0 }
                | Limitation::AppendTruncated { items: 0 }
                | Limitation::SecretLeftoverOutlived { count: 0 }
        )
    }) {
        return Err(Unclassifiable::Limitation);
    }
    Ok(())
}

/// A step's code must name the class its status raises; a warn is an
/// absorbed error, and ok or not-run steps raise nothing.
fn code(index: usize, step: &Step) -> Result<(), Unclassifiable> {
    let Some(code) = step.code() else {
        return Ok(());
    };
    let fits = match step.status() {
        Status::Error | Status::Warn => code.class() == Exit::Error,
        Status::Fail => code.class() == Exit::Fail,
        Status::Ok | Status::NotRun => false,
    };
    if fits {
        Ok(())
    } else {
        Err(Unclassifiable::StepCode { step: index })
    }
}

fn elisions(index: usize, step: &Step) -> Result<(), Unclassifiable> {
    let refused = Err(Unclassifiable::Elision { step: index });
    if !step.elisions().is_empty() && step.status() == Status::NotRun {
        return refused;
    }
    for elision in step.elisions() {
        let fits = match elision {
            Elision::DurationWait { reason, .. } | Elision::Eval { reason, .. } => {
                !reason.trim().is_empty()
            }
            Elision::OptionalMiss { code } => {
                step.status() == Status::Warn && step.code() == Some(*code)
            }
            Elision::MatrixCellSkipped { .. } => false,
        };
        if !fits {
            return refused;
        }
    }
    Ok(())
}

fn not_run(run: &Run, index: usize, step: &Step) -> Result<(), Unclassifiable> {
    let Some(cause) = step.not_run_cause() else {
        return Ok(());
    };
    let earlier = &run.steps()[..index];
    let holds = step.status() == Status::NotRun
        && match cause {
            NotRunCause::Branch => true,
            NotRunCause::Bail => earlier
                .iter()
                .any(|s| matches!(s.status(), Status::Fail | Status::Error)),
            NotRunCause::AbortedPage => {
                earlier.iter().any(|s| s.status() == Status::Error) || infra_raised(run)
            }
        };
    if holds {
        Ok(())
    } else {
        Err(Unclassifiable::NotRunCause { step: index })
    }
}

fn infra_raised(run: &Run) -> bool {
    run.conditions()
        .iter()
        .any(|condition| matches!(condition, Condition::Infra(_)))
}

/// Every cell is addressable once, and every skip names a cause the run
/// actually holds: a bail follows a cell that failed or errored, an
/// infra skip follows an infrastructure failure. Either way the run can
/// never exit 0 or 5.
fn cells(run: &Run) -> Result<(), Unclassifiable> {
    let mut ids = BTreeSet::new();
    for (index, cell) in run.cells().iter().enumerate() {
        if !cell.well_formed() || !ids.insert(cell.id()) {
            return Err(Unclassifiable::Cell { cell: index });
        }
        match cell.skip_reason() {
            None => {}
            Some(SkipReason::Bail) => {
                let failed_before = run.steps().iter().any(|step| {
                    step.cell().is_some_and(|c| c < index)
                        && matches!(step.status(), Status::Fail | Status::Error)
                });
                if !failed_before {
                    return Err(Unclassifiable::BailWithoutFailure { cell: index });
                }
            }
            Some(SkipReason::Infra) if !infra_raised(run) => {
                return Err(Unclassifiable::InfraSkipWithoutInfra { cell: index });
            }
            Some(SkipReason::Infra) => {}
        }
    }
    Ok(())
}
