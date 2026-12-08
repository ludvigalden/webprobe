//! The reservation a request carries: the class default, replaced by
//! the clamped learned peaks once enough runs exist, with a declared
//! `reserve` winning field by field.

use crate::Error;
use crate::learn::{Ignored, LearnKey, Learned};
use crate::location::Ledger;
use crate::probe::{Source, Totals};
use crate::record::{Class, LearnRecord};

/// Completed runs before learned peaks replace the class default.
pub const LEARN_MIN_RUNS: u64 = 3;

const MIB: u64 = 1 << 20;

impl Class {
    /// The class default memory reservation, in MiB, measured 2026-11-04
    /// from leased runs of light and heavy documents per class (light
    /// worst peak 47.3 MiB; full worst peak 455 MiB) with headroom for
    /// heavier pages.
    pub const fn default_mem_mib(self) -> u64 {
        match self {
            Class::Light => 64,
            Class::Full => 640,
        }
    }

    /// The class default CPU reservation, in millicores, measured in the
    /// same runs (light worst 273, full worst 1221).
    pub const fn default_millicores(self) -> u64 {
        match self {
            Class::Light => 300,
            Class::Full => 1250,
        }
    }
}

/// A document's `reserve` header, already in ledger units. Either
/// field may be absent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Declared {
    pub mem_mib: Option<u64>,
    pub millicores: Option<u64>,
}

/// Where one reserved value came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    Default,
    /// The learned estimate after clamping; `clamped` says whether a
    /// bound moved it.
    Learned {
        runs: u64,
        clamped: bool,
    },
    Declared,
}

/// The resolved reservation, with its provenance.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Reservation {
    pub mem_mib: u64,
    pub millicores: u64,
    pub mem_origin: Origin,
    pub cpu_origin: Origin,
    /// Runs folded so far when fewer than [`LEARN_MIN_RUNS`] exist.
    pub learning_runs: Option<u64>,
    /// A learned record that exists but was not used.
    pub ignored: Option<Ignored>,
}

/// Resolves the reservation for `class` against `budget`.
///
/// A declared value below the class default refuses `under-reserve`:
/// vet refuses it first, and the lease never quietly raises it.
pub fn resolve(
    class: Class,
    declared: Declared,
    learned: &Learned,
    budget: Totals,
) -> Result<Reservation, Error> {
    let default_mem = class.default_mem_mib();
    let default_cpu = class.default_millicores();
    for (field, value, floor) in [
        ("memory-mib", declared.mem_mib, default_mem),
        ("millicores", declared.millicores, default_cpu),
    ] {
        if let Some(v) = value.filter(|v| *v < floor) {
            return Err(Error::UnderReserve {
                field,
                declared: v,
                default: floor,
            });
        }
    }
    let mut out = Reservation {
        mem_mib: default_mem,
        millicores: default_cpu,
        mem_origin: Origin::Default,
        cpu_origin: Origin::Default,
        learning_runs: None,
        ignored: None,
    };
    match learned {
        Learned::Absent => {}
        Learned::Ignored(why) => out.ignored = Some(why.clone()),
        Learned::Found(r) if r.runs < LEARN_MIN_RUNS => out.learning_runs = Some(r.runs),
        Learned::Found(r) => apply_learned(&mut out, class, r, budget),
    }
    if let Some(v) = declared.mem_mib {
        out.mem_mib = v;
        out.mem_origin = Origin::Declared;
    }
    if let Some(v) = declared.millicores {
        out.millicores = v;
        out.cpu_origin = Origin::Declared;
    }
    Ok(out)
}

/// Memory in [0.5 × default, min(1.5 × learned, budget)], CPU in
/// [default, budget]. A floor above its ceiling wins: admission then
/// refuses what cannot fit rather than admit it understated.
fn apply_learned(out: &mut Reservation, class: Class, r: &LearnRecord, budget: Totals) {
    let budget_mib = budget.memory_bytes / MIB;
    let mem_floor = class.default_mem_mib().div_ceil(2);
    let mem_ceiling = (u128::from(r.mem_peak_mib) * 3)
        .div_ceil(2)
        .min(u128::from(budget_mib));
    let mem = u128::from(r.mem_peak_mib)
        .min(mem_ceiling)
        .max(u128::from(mem_floor));
    let mem = u64::try_from(mem).unwrap_or(u64::MAX);
    let cpu = r
        .cpu_millicores
        .min(budget.millicores)
        .max(class.default_millicores());
    out.mem_mib = mem;
    out.millicores = cpu;
    out.mem_origin = Origin::Learned {
        runs: r.runs,
        clamped: mem != r.mem_peak_mib,
    };
    out.cpu_origin = Origin::Learned {
        runs: r.runs,
        clamped: cpu != r.cpu_millicores,
    };
}

impl Ledger {
    /// Resolves the reservation of `key` in one fenced round: the
    /// learned record and the budget are read together.
    pub fn reservation(
        &self,
        source: &Source,
        key: &LearnKey,
        declared: Declared,
    ) -> Result<Reservation, Error> {
        self.fence_probed("reserve", source, |f, probe| {
            let learned = f.load_learn(key);
            resolve(key.class(), declared, &learned, probe.admission.budget)
        })
    }
}
