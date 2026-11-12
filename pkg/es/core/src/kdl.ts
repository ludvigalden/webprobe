// The `kdl` tagged template: interpolated values become safe KDL v2
// literals — strings quoted, numbers and booleans bare — and
// everything else, secrets above all, is refused.

import { KdlTemplateError } from "./errors";

/** An opaque secret marker; see {@link Secret}. */
const secretBrand = Symbol("webprobe.secret");

/**
 * A value that must reach webprobe only through a `set` binding, a
 * session `set`, or a provider answer — never through document text.
 * The `kdl` template refuses it; `run` refuses it in one-shot `set`
 * (the one-shot `--set` flag has no secret spelling); `Session.run`
 * sends it in the session's secret envelope.
 */
export class Secret {
	private declare readonly [secretBrand]: true;

	private constructor(readonly value: string) {}

	/** Wrap a secret value. */
	static of(value: string): Secret {
		return new Secret(value);
	}
}

/** Whether a value is a {@link Secret}. */
export function isSecret(value: unknown): value is Secret {
	return value instanceof Secret;
}

/** One interpolated value as a KDL v2 literal, or a refusal. */
function literal(value: unknown): string {
	if (typeof value === "string") {
		if (value.includes("${")) {
			throw new KdlTemplateError(
				'an interpolated string contains "${", which document ' +
					"interpolation would read; pass it through a set binding instead",
			);
		}
		return quote(value);
	}
	if (typeof value === "number") {
		if (!Number.isFinite(value)) {
			throw new KdlTemplateError("an interpolated number is not finite");
		}
		return String(value);
	}
	if (typeof value === "boolean") {
		return value ? "#true" : "#false";
	}
	if (isSecret(value)) {
		throw new KdlTemplateError(
			"a Secret never enters document text; bind it with set instead",
		);
	}
	throw new KdlTemplateError(
		`an interpolated ${typeName(value)} has no KDL literal form`,
	);
}

/** A string as a KDL v2 quoted string. */
export function quote(text: string): string {
	let out = '"';
	for (const character of text) {
		switch (character) {
			case '"':
				out += '\\"';
				break;
			case "\\":
				out += "\\\\";
				break;
			case "\n":
				out += "\\n";
				break;
			case "\r":
				out += "\\r";
				break;
			case "\t":
				out += "\\t";
				break;
			default:
				if ((character.codePointAt(0) ?? 0) < 0x20) {
					out += `\\u{${(character.codePointAt(0) ?? 0).toString(16)}}`;
				} else {
					out += character;
				}
		}
	}
	return `${out}"`;
}

function typeName(value: unknown): string {
	if (value === null) return "null";
	if (Array.isArray(value)) return "array";
	return typeof value;
}

/**
 * Build one piece of KDL from a template. Every interpolation is a
 * value, never markup:
 *
 * ```ts
 * kdl`expect "${heading}" eq ${expected}` // strings quoted, numbers bare
 * ```
 */
export function kdl(
	strings: TemplateStringsArray,
	...values: unknown[]
): string {
	let out = "";
	for (let at = 0; at < strings.length; at++) {
		out += strings[at];
		if (at < values.length) {
			out += literal(values[at]);
		}
	}
	return out;
}
