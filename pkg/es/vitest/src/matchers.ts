// Assertion mapping: a webprobe outcome becomes either a vitest
// assertion failure (the page or document is wrong) or a thrown
// error (the host or invocation is at fault).

import type {
	CommandResult,
	Outcome,
	RunResult,
	StepRecord,
} from "@ludvigalden/webprobe-core";
import { expect } from "vitest";

/**
 * Turn one run's outcome into a test verdict. FAIL steps become
 * assertion failures; error, invalid, infra and interrupted outcomes
 * throw as errors; vacuity fails (a green verdict with nothing
 * checked is not green). `expectedKind` lets a negative test pin a
 * specific non-pass kind.
 */
export function assertOutcome(
	result: RunResult,
	expectedKind?: Outcome["kind"],
): Outcome {
	const outcome = result.outcome;
	if (expectedKind !== undefined) {
		expect(outcome.kind, `the run outcome (${outcome.kind})`).toBe(
			expectedKind,
		);
		return outcome;
	}
	switch (outcome.kind) {
		case "pass":
			return outcome;
		case "fail":
			for (const step of result.steps) {
				// The CLI prints FAIL in upper case so it stands out.
				if (step.status === "FAIL" || step.refusal !== null) {
					expect.fail(formatStep(step));
				}
			}
			expect.fail(
				outcome.leak
					? "the run failed its secret leak scan"
					: `the run failed (${result.summary?.counts.checks.fail ?? "?"} failing checks)`,
			);
			return outcome;
		case "vacuous":
			expect.fail("the run executed no check: a vacuous run is never green");
			return outcome;
		case "invalid":
			expect.fail(
				`the document was refused:\n${outcome.kind === "invalid" ? outcome.diagnostics.join("\n") : ""}`,
			);
			return outcome;
		case "error":
		case "infra":
		case "interrupted":
			throw new Error(
				`webprobe ${outcome.kind}${outcome.kind === "infra" ? ` (${outcome.name})` : ""}: ${outcome.kind === "error" ? outcome.reason : ""}`.trim(),
			);
	}
}

/** One failing step as a message a developer can act on. */
export function formatStep(step: StepRecord): string {
	const where = [step.path, step.label === null ? null : `(${step.label})`]
		.filter(Boolean)
		.join(" ");
	if (step.refusal !== null) {
		return `${where}: refused ${step.refusal.code} (${step.refusal.source}): ${step.refusal.message}`;
	}
	const observed =
		step.observed === null ? "nothing" : JSON.stringify(step.observed);
	const expected =
		step.expected === null
			? ""
			: `, expected ${step.expected.op} ${JSON.stringify(step.expected.value)}`;
	return `${where}: observed ${observed}${expected}`;
}

/**
 * Turn one session command's result into a test verdict. A step that
 * declares itself setup may execute no check; any other zero-check
 * command fails, so a vitest test is never green with nothing
 * checked.
 */
export function assertCommand(
	result: CommandResult,
	setup: boolean,
): CommandResult {
	const outcome = result.outcome;
	switch (outcome.kind) {
		case "pass":
			if (
				!setup &&
				(result.checks === null || result.checks.checks.executed === 0)
			) {
				expect.fail(
					`${result.id} executed no check; declare it { setup: true } if it is a setup step`,
				);
			}
			return result;
		case "fail":
		case "invalid":
		case "vacuous":
			expect.fail(commandFailure(result));
			return result;
		case "error":
		case "infra":
		case "interrupted":
			throw new Error(
				`webprobe ${outcome.kind}${outcome.kind === "infra" ? ` (${outcome.name})` : ""}: ${result.reason}`.trim(),
			);
	}
}

function commandFailure(result: CommandResult): string {
	const failing = result.steps
		.filter((step) => step.status === "FAIL" || step.refusal !== null)
		.map(formatStep);
	const head = `session step ${result.id} ${result.outcome.kind}: ${result.reason}`;
	return failing.length === 0 ? head : `${head}\n${failing.join("\n")}`;
}
