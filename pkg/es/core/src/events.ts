// Hand-written fail-closed parsers for the binary's two encodings:
// the one-shot `--format json` document and the session wire's step
// records. A mistyped or missing field is a ResultContractError,
// never a partial value.

import { ResultContractError } from "./errors";

/** The schema version the emitted documents carry. */
export const SCHEMA_VERSION = 1;

/** One step record, the unit both encodings report per step. */
export interface StepRecord {
	readonly seq: number;
	readonly path: string;
	readonly line: number | null;
	readonly node: string;
	readonly label: string | null;
	readonly status: string;
	readonly code: string | null;
	readonly observed: string | null;
	readonly expected: { op: string; value: string; tol: string | null } | null;
	readonly capture: { as: string; type: string; secret: boolean } | null;
	readonly artifacts: {
		kind: string;
		path: string;
		rel: string;
		sha256: string;
	}[];
	readonly durationMs: number | null;
	/** Refusal-shaped records (vet refusals) carry these instead. */
	readonly refusal: {
		code: string;
		source: string;
		message: string;
		/** The reader's notes, such as a near-miss suggestion; often empty. */
		notes: string[];
	} | null;
}

/** A note event (class, flow and their peers) riding the document. */
export interface NoteRecord {
	readonly type: string;
	readonly message: string;
}

/** The run summary the verdict nests and the session summary carries. */
export interface RunSummary {
	readonly runid: string;
	readonly counts: {
		readonly checks: {
			readonly sites: number;
			readonly executed: number;
			readonly ok: number;
			readonly fail: number;
			readonly warn: number;
			readonly error: number;
			readonly notRun: number;
		};
		readonly steps: number;
		readonly captures: number;
	};
	readonly elisions: {
		readonly durationWaits: number;
		readonly durationWaitMs: number;
		readonly optionalMisses: number;
		readonly evalUses: number;
		readonly cellsSkipped: number;
	};
	readonly leakScan: string | null;
	readonly artifactDir: string | null;
}

/** The verdict event of a one-shot document. */
export interface VerdictRecord {
	readonly exitCode: number;
	readonly exitName: string;
	readonly reason: string;
	/** The machine code the verdict names, when it names one. */
	readonly code: string | null;
	readonly summary: RunSummary | null;
}

/** The parsed one-shot `--format json` document. */
export interface RunDocument {
	readonly steps: StepRecord[];
	readonly notes: NoteRecord[];
	readonly verdict: VerdictRecord;
}

function objectOf(value: unknown, what: string): Record<string, unknown> {
	if (typeof value !== "object" || value === null || Array.isArray(value)) {
		throw new ResultContractError(`${what} is not an object`);
	}
	return value as Record<string, unknown>;
}

function stringOf(
	object: Record<string, unknown>,
	key: string,
	what: string,
): string {
	const value = object[key];
	if (typeof value !== "string") {
		throw new ResultContractError(`${what}.${key} is not a string`);
	}
	return value;
}

function optString(
	object: Record<string, unknown>,
	key: string,
): string | null {
	const value = object[key];
	return value === null || value === undefined
		? null
		: String(requireString(value, key));
}

function requireString(value: unknown, key: string): string {
	if (typeof value !== "string") {
		throw new ResultContractError(`${key} is not a string`);
	}
	return value;
}

/** Whether the binary wrote a secret's marker in a field's place. */
export function isRedacted(value: unknown): boolean {
	return typeof value === "string" && value.startsWith("«secret:");
}

function numberOrNull(
	object: Record<string, unknown>,
	key: string,
): number | null {
	const value = object[key];
	if (value === null || value === undefined) return null;
	// A number that equals a secret is written as the secret's marker.
	if (isRedacted(value)) return null;
	if (typeof value !== "number" || !Number.isInteger(value)) {
		throw new ResultContractError(`${key} is not an integer`);
	}
	return value;
}

function numberOr(
	object: Record<string, unknown>,
	key: string,
	or: number,
): number {
	return numberOrNull(object, key) ?? or;
}

function arrayOf(value: unknown, what: string): unknown[] {
	if (!Array.isArray(value)) {
		throw new ResultContractError(`${what} is not an array`);
	}
	return value;
}

/** One step record, strictly parsed. Exported for the session wire's steps. */
export function stepOf(value: unknown): StepRecord {
	const object = objectOf(value, "a step record");
	const refusalObject = object["source"];
	if (typeof refusalObject === "string") {
		// The refusal encoding: status "error", a code, a site and a
		// message, no seq.
		const status = stringOf(object, "status", "a refusal record");
		if (status !== "error") {
			throw new ResultContractError(
				`a refusal record carries status ${status}`,
			);
		}
		return {
			seq: -1,
			path: "",
			line: numberOr(object, "line", 0),
			node: "",
			label: null,
			status,
			code: stringOf(object, "code", "a refusal record"),
			observed: null,
			expected: null,
			capture: null,
			artifacts: [],
			durationMs: null,
			refusal: {
				code: stringOf(object, "code", "a refusal record"),
				source: refusalObject,
				message: stringOf(object, "message", "a refusal record"),
				notes:
					object["notes"] === undefined
						? []
						: arrayOf(object["notes"], "a refusal's notes").map((note) =>
								requireString(note, "notes"),
							),
			},
		};
	}
	const expected = object["expected"];
	const capture = object["capture"];
	return {
		seq: numberOr(object, "seq", -1),
		path: stringOf(object, "path", "a step record"),
		line: numberOrNull(object, "line"),
		node: stringOf(object, "node", "a step record"),
		label: optString(object, "label"),
		status: stringOf(object, "status", "a step record"),
		code: optString(object, "code"),
		observed: optString(object, "observed"),
		expected:
			expected === null || expected === undefined ? null : expectedOf(expected),
		capture:
			capture === null || capture === undefined ? null : captureOf(capture),
		artifacts: arrayOf(object["artifacts"] ?? [], "step artifacts").map(
			(entry) => {
				const artifact = objectOf(entry, "an artifact");
				return {
					kind: stringOf(artifact, "kind", "an artifact"),
					path: stringOf(artifact, "path", "an artifact"),
					rel: stringOf(artifact, "rel", "an artifact"),
					sha256: stringOf(artifact, "sha256", "an artifact"),
				};
			},
		),
		durationMs: numberOrNull(object, "duration_ms"),
		refusal: null,
	};
}

function expectedOf(value: unknown): StepRecord["expected"] {
	const object = objectOf(value, "a step expectation");
	return {
		op: stringOf(object, "op", "a step expectation"),
		value: stringOf(object, "value", "a step expectation"),
		tol: optString(object, "tol"),
	};
}

function captureOf(value: unknown): StepRecord["capture"] {
	const object = objectOf(value, "a step capture");
	const secret = object["secret"];
	if (typeof secret !== "boolean") {
		throw new ResultContractError("a step capture's secret is not a boolean");
	}
	return {
		as: stringOf(object, "as", "a step capture"),
		type: stringOf(object, "type", "a step capture"),
		secret,
	};
}

function summaryOf(value: unknown): RunSummary {
	const object = objectOf(value, "the summary");
	const counts = objectOf(object["counts"], "summary.counts");
	const checks = objectOf(counts["checks"], "summary.counts.checks");
	const elisions = objectOf(object["elisions"], "summary.elisions");
	return {
		runid: stringOf(object, "runid", "the summary"),
		counts: {
			checks: {
				sites: numberOr(checks, "sites", 0),
				executed: numberOr(checks, "executed", 0),
				ok: numberOr(checks, "ok", 0),
				fail: numberOr(checks, "fail", 0),
				warn: numberOr(checks, "warn", 0),
				error: numberOr(checks, "error", 0),
				notRun: numberOr(checks, "not_run", 0),
			},
			steps: numberOr(counts, "steps", 0),
			captures: numberOr(counts, "captures", 0),
		},
		elisions: {
			durationWaits: numberOr(elisions, "duration_waits", 0),
			durationWaitMs: numberOr(elisions, "duration_wait_ms", 0),
			optionalMisses: numberOr(elisions, "optional_misses", 0),
			evalUses: numberOr(elisions, "eval_uses", 0),
			cellsSkipped: numberOr(elisions, "cells_skipped", 0),
		},
		leakScan: optString(object, "leak_scan"),
		artifactDir: optString(object, "artifact_dir"),
	};
}

/**
 * Parse the one-shot `--format json` document: exactly one JSON
 * value, the pinned schema version, a steps array and a verdict.
 */
export function parseRunDocument(stdout: string): RunDocument {
	let parsed: unknown;
	try {
		parsed = JSON.parse(stdout);
	} catch (cause) {
		throw new ResultContractError(
			`stdout is not exactly one JSON document (${String(cause)})`,
		);
	}
	const document = objectOf(parsed, "the run document");
	const version = document["schemaVersion"];
	if (version !== SCHEMA_VERSION) {
		throw new ResultContractError(
			`schemaVersion is ${String(version)}, not ${SCHEMA_VERSION}`,
		);
	}
	const steps: StepRecord[] = [];
	const notes: NoteRecord[] = [];
	for (const entry of arrayOf(document["events"] ?? [], "the events array")) {
		const object = objectOf(entry, "an event");
		const type = stringOf(object, "type", "an event");
		if (type === "step") {
			steps.push(stepOf(entry));
		} else {
			notes.push({
				type,
				message: stringOf(object, "message", `a ${type} event`),
			});
		}
	}
	const verdict = objectOf(document["verdict"], "the verdict");
	const verdictType = stringOf(verdict, "type", "the verdict");
	if (verdictType !== "verdict") {
		throw new ResultContractError(`the verdict event's type is ${verdictType}`);
	}
	const exitCode = numberOrNull(verdict, "exit_code");
	if (exitCode === null) {
		throw new ResultContractError("the verdict names no integer exit_code");
	}
	const rawSummary = verdict["summary"];
	return {
		steps,
		notes,
		verdict: {
			exitCode,
			exitName: stringOf(verdict, "exit_name", "the verdict"),
			reason: stringOf(verdict, "reason", "the verdict"),
			code: optString(verdict, "code"),
			summary:
				rawSummary === null || rawSummary === undefined
					? null
					: summaryOf(rawSummary),
		},
	};
}
