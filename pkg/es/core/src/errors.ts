// Typed errors of @ludvigalden/webprobe-core. Every failure the
// package produces is one of these classes; callers match on the
// class, never on message text.

/** The base of every error this package throws. */
export class WebprobeError extends Error {
	constructor(message: string, options?: { cause?: unknown }) {
		super(message, options);
		this.name = new.target.name;
	}
}

/** Which source a binary was sought from. */
export type BinarySource = "configured" | "env" | "path";

/**
 * No usable webprobe binary was found, or an explicitly named one
 * failed its `--version` probe. An explicit source (a configured path
 * or `WEBPROBE_BINARY_PATH`) never falls back to the next source: an
 * explicit choice that is wrong is an error.
 */
export class BinaryResolutionError extends WebprobeError {
	readonly source: BinarySource | null;

	constructor(source: BinarySource | null, message: string) {
		super(message);
		this.source = source;
	}
}

/** The resolved binary's version is outside the supported range. */
export class BinaryVersionError extends WebprobeError {
	readonly version: string;
	readonly supported: string;

	constructor(version: string, supported: string) {
		super(
			`webprobe ${version} is outside the supported range ${supported}; ` +
				"point binaryPath or WEBPROBE_BINARY_PATH at a compatible build",
		);
		this.version = version;
		this.supported = supported;
	}
}

/** The webprobe process could not be spawned at all. */
export class WebprobeSpawnError extends WebprobeError {
	readonly argv: readonly string[];

	constructor(argv: readonly string[], cause: unknown) {
		super(`could not spawn ${argv[0] ?? ""}: ${String(cause)}`, { cause });
		this.argv = argv;
	}
}

/**
 * The binary's output violated the result contract: not exactly one
 * JSON document, a wrong schema version, an unknown event type, a
 * missing or mistyped required field, trailing output, or an exit
 * code that disagrees with the verdict it printed. No partial result
 * is returned.
 */
export class ResultContractError extends WebprobeError {
	constructor(message: string) {
		super(`result contract violated: ${message}`);
	}
}

/** The binary exited with a code outside the closed exit union. */
export class CliContractError extends WebprobeError {
	readonly exitCode: number;

	constructor(exitCode: number) {
		super(
			`webprobe exited ${exitCode}, which is no code the CLI contract defines`,
		);
		this.exitCode = exitCode;
	}
}

/**
 * The call outran its timeout. The child was interrupted (so
 * webprobe's release path runs) and then killed; this is distinct
 * from any exit webprobe itself produces.
 */
export class WebprobeTimeoutError extends WebprobeError {
	readonly timeoutMs: number;

	constructor(timeoutMs: number) {
		super(`the call exceeded its ${timeoutMs} ms timeout`);
		this.timeoutMs = timeoutMs;
	}
}

/** The call was aborted through its AbortSignal. */
export class WebprobeAbortError extends WebprobeError {
	constructor(cause?: unknown) {
		super("the call was aborted", { cause });
	}
}

/**
 * A programmer error: the invocation itself was wrong (webprobe's
 * usage exit, 6). No document was judged, so it is thrown rather than
 * returned.
 */
export class WebprobeUsageError extends WebprobeError {
	constructor(message: string) {
		super(`usage: ${message}`);
	}
}

/**
 * The session wire desynchronised: a bad hello, an event for an
 * unknown command, a sequence gap, or malformed framing. The session
 * is torn down.
 */
export class ProtocolError extends WebprobeError {
	constructor(message: string) {
		super(`session protocol error: ${message}`);
	}
}

/** A `kdl` template interpolation the template refuses to embed. */
export class KdlTemplateError extends WebprobeError {
	constructor(message: string) {
		super(`kdl template: ${message}`);
	}
}
