//! The reservation sentence of the usage docs against the code that
//! defines it: `Class::default_mem_mib` and `Class::default_millicores`
//! in `pkg/rs/lease/src/reserve.rs`. The doc must contain exactly the
//! sentence the code's numbers render to. The source is read as text, so
//! xtask takes no dependency on the lease crate.

use std::fs;
use std::path::Path;

const SOURCE: &str = "pkg/rs/lease/src/reserve.rs";
const DOC: &str = "context/profiles/usage/packages/invocation/reference/queueing_and_leases.md";

/// Run the check and report every violation found.
pub(crate) fn run(root: &Path) -> Result<(), Vec<String>> {
    let read = |rel: &str| {
        fs::read_to_string(root.join(rel))
            .map_err(|error| vec![format!("docfacts: cannot read {rel}: {error}")])
    };
    let source = read(SOURCE)?;
    let doc = read(DOC)?;
    let mut values = Vec::new();
    for function in ["default_mem_mib", "default_millicores"] {
        for class in ["Full", "Light"] {
            match arm(&source, function, class) {
                Some(value) => values.push(value),
                None => {
                    return Err(vec![format!(
                        "docfacts: {SOURCE} has no `Class::{class} => N` arm in `{function}`"
                    )]);
                }
            }
        }
    }
    let [full_mem, light_mem, full_cpu, light_cpu] = values[..] else {
        unreachable!("four arms were read")
    };
    let expected = format!(
        "full {full_mem} MiB and {}, light {light_mem} MiB and {}",
        cores(full_cpu),
        cores(light_cpu),
    );
    // The sentence may wrap in the doc: compare on collapsed whitespace.
    let collapsed = doc.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.contains(&expected) {
        Ok(())
    } else {
        Err(vec![format!(
            "docfacts: {DOC} does not state the class defaults of {SOURCE}: expected \"{expected}\""
        )])
    }
}

/// The number of the `Class::<class> => N` arm in the body of `fn <function>`.
fn arm(source: &str, function: &str, class: &str) -> Option<u64> {
    let body = source.split(&format!("fn {function}(")).nth(1)?;
    let body = body.split("\n    }\n").next()?;
    let rest = body.split(&format!("Class::{class} =>")).nth(1)?;
    rest.trim_start()
        .split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse()
        .ok()
}

/// Millicores as the doc writes cores: 1250 is "1.25 cores", 300 is
/// "0.3 core"; one core or less is singular.
fn cores(millicores: u64) -> String {
    let whole = millicores / 1000;
    let fraction = format!("{:03}", millicores % 1000);
    let fraction = fraction.trim_end_matches('0');
    let number = if fraction.is_empty() {
        whole.to_string()
    } else {
        format!("{whole}.{fraction}")
    };
    let unit = if millicores <= 1000 { "core" } else { "cores" };
    format!("{number} {unit}")
}
