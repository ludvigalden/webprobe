// The typed exit union, mirroring the CLI's own table: every exit
// webprobe produces maps to exactly one outcome kind, and anything
// else is a contract error.

import { CliContractError, WebprobeUsageError } from "./errors";

/** What one run or one session command decided. */
export type Outcome =
	| { kind: "pass"; code: 0 }
	| { kind: "fail"; code: 1; leak: boolean }
	| { kind: "invalid"; code: 2; diagnostics: string[] }
	| { kind: "error"; code: 3; reason: string }
	| { kind: "infra"; code: 4; name: string }
	| { kind: "vacuous"; code: 5 }
	| { kind: "interrupted"; code: 130 | 143 };

/** The names the verdict record and the session result carry. */
const NAMES: Record<number, Outcome["kind"]> = {
	0: "pass",
	1: "fail",
	2: "invalid",
	3: "error",
	4: "infra",
	5: "vacuous",
	130: "interrupted",
	143: "interrupted",
};

/**
 * One exit code as an outcome. Usage (6) is a programmer error and is
 * thrown, because no document was judged; any other unknown code is a
 * contract error.
 */
export function outcomeOf(
	code: number,
	detail: {
		leak?: boolean;
		diagnostics?: string[];
		reason?: string;
		name?: string;
	} = {},
): Outcome {
	const kind = NAMES[code];
	if (kind === undefined) {
		if (code === 6) {
			throw new WebprobeUsageError(
				detail.reason ??
					"the invocation was refused before any document was judged",
			);
		}
		throw new CliContractError(code);
	}
	switch (kind) {
		case "pass":
			return { kind, code: 0 };
		case "fail":
			return { kind, code: 1, leak: detail.leak === true };
		case "invalid":
			return { kind, code: 2, diagnostics: detail.diagnostics ?? [] };
		case "error":
			return { kind, code: 3, reason: detail.reason ?? "" };
		case "infra":
			return { kind, code: 4, name: detail.name ?? "" };
		case "vacuous":
			return { kind, code: 5 };
		case "interrupted":
			return { kind, code: code === 143 ? 143 : 130 };
	}
}
