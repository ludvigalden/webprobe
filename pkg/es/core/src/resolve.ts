// Binary resolution: a configured path, then WEBPROBE_BINARY_PATH,
// then a PATH probe — each candidate verified with `--version`, and
// no fallback ever when an explicit source is wrong.

import { spawn } from "node:child_process";
import { access, constants } from "node:fs/promises";
import { delimiter, join } from "node:path";

import { BinaryResolutionError, BinaryVersionError } from "./errors";

/** The environment variable naming a binary explicitly. */
export const BINARY_PATH_ENV = "WEBPROBE_BINARY_PATH";

/**
 * The binary versions this package's wire handling is pinned to: the
 * minor line of the binary released beside it. The binary is pre-1.0,
 * so the range is one minor line. `xtask esrange` (a lint task) fails
 * when it no longer covers the workspace version in Cargo.toml.
 */
export const SUPPORTED_BINARY_RANGE = "^0.10";

/** Where a resolved binary came from. */
export type BinarySource = "configured" | "env" | "path";

/** A verified webprobe binary. */
export interface ResolvedBinary {
	/** The absolute or command path to invoke. */
	readonly path: string;
	/** The semver `--version` printed. */
	readonly version: string;
	readonly source: BinarySource;
}

/** Options for {@link resolveBinary}. */
export interface ResolveOptions {
	/** An explicit binary path; a wrong one is an error, never a fallback. */
	binaryPath?: string;
	/** How long each `--version` probe may take (default 2000 ms). */
	probeTimeoutMs?: number;
}

interface Probe {
	version: string;
}

// Probes are cached per process per path: the same binary answers
// once.
const probed = new Map<string, Probe>();

async function executable(path: string): Promise<boolean> {
	try {
		await access(path, constants.X_OK);
		return true;
	} catch {
		return false;
	}
}

/** One `--version` probe of a candidate path. */
async function probe(
	path: string,
	timeoutMs: number,
	source: BinarySource,
): Promise<Probe> {
	const cached = probed.get(path);
	if (cached) {
		return cached;
	}
	const answer = await new Promise<Probe | null>((resolve) => {
		const child = spawn(path, ["--version"], {
			stdio: ["ignore", "pipe", "pipe"],
		});
		let stdout = "";
		let settled = false;
		const done = (answer: Probe | null) => {
			if (!settled) {
				settled = true;
				resolve(answer);
			}
		};
		const timer = setTimeout(() => {
			child.kill("SIGKILL");
			done(null);
		}, timeoutMs);
		child.stdout.on("data", (chunk: Buffer) => {
			stdout += chunk.toString("utf8");
		});
		child.on("error", () => {
			clearTimeout(timer);
			done(null);
		});
		child.on("close", (code: number | null) => {
			clearTimeout(timer);
			const match = /^webprobe (\d+\.\d+\.\d+\S*)/m.exec(stdout);
			done(code === 0 && match ? { version: match[1] } : null);
		});
	});
	if (!answer) {
		throw new BinaryResolutionError(
			source,
			`${path} did not answer \`webprobe <version>\` to --version within ${timeoutMs} ms`,
		);
	}
	probed.set(path, answer);
	return answer;
}

/** Whether a version satisfies the caret range above. */
function supported(version: string): boolean {
	const match = /^(\d+)\.(\d+)\.(\d+)/.exec(version);
	const range = /^\^(\d+)\.(\d+)$/.exec(SUPPORTED_BINARY_RANGE);
	if (!match || !range) return false;
	const [major, minor] = [Number(match[1]), Number(match[2])];
	const [wantMajor, wantMinor] = [Number(range[1]), Number(range[2])];
	if (major !== wantMajor) return false;
	return wantMajor === 0 ? minor === wantMinor : minor >= wantMinor;
}

/**
 * Resolve the webprobe binary. The configured path wins, then the
 * environment, then a PATH probe; an explicit source that fails never
 * falls through, and no binary at all is a typed error naming all
 * three sources.
 */
export async function resolveBinary(
	options: ResolveOptions = {},
): Promise<ResolvedBinary> {
	const timeout = options.probeTimeoutMs ?? 2000;

	if (options.binaryPath !== undefined) {
		if (!(await executable(options.binaryPath))) {
			throw new BinaryResolutionError(
				"configured",
				`the configured binary path ${options.binaryPath} is not executable`,
			);
		}
		return verified(options.binaryPath, "configured", timeout);
	}

	const fromEnv = process.env[BINARY_PATH_ENV];
	if (fromEnv !== undefined && fromEnv !== "") {
		if (!(await executable(fromEnv))) {
			throw new BinaryResolutionError(
				"env",
				`${BINARY_PATH_ENV} names ${fromEnv}, which is not executable`,
			);
		}
		return verified(fromEnv, "env", timeout);
	}

	const dirs = (process.env.PATH ?? "").split(delimiter).filter(Boolean);
	for (const dir of dirs) {
		const candidate = join(dir, "webprobe");
		if (!(await executable(candidate))) continue;
		try {
			return await verified(candidate, "path", timeout);
		} catch (error) {
			if (error instanceof BinaryVersionError) throw error;
			// A PATH candidate that fails its probe is skipped: the PATH
			// leg is a search, and only its total failure is an error.
		}
	}
	throw new BinaryResolutionError(
		null,
		"no webprobe binary was found: pass binaryPath, set " +
			`${BINARY_PATH_ENV}, or put a webprobe that answers --version on PATH`,
	);
}

async function verified(
	path: string,
	source: BinarySource,
	timeout: number,
): Promise<ResolvedBinary> {
	const { version } = await probe(path, timeout, source);
	if (!supported(version)) {
		throw new BinaryVersionError(version, SUPPORTED_BINARY_RANGE);
	}
	return { path, version, source };
}
