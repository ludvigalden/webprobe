// One-shot runs: spawn the real binary, feed one KDL document to its
// stdin, strictly validate the single JSON document it prints, and
// surface the exit as a typed outcome. Every call carries a timeout.

import { type ChildProcess, spawn } from "node:child_process";
import {
	ResultContractError,
	WebprobeAbortError,
	WebprobeError,
	WebprobeSpawnError,
	WebprobeTimeoutError,
	WebprobeUsageError,
} from "./errors";
import type { RunDocument, StepRecord } from "./events";
import { parseRunDocument } from "./events";
import { isSecret } from "./kdl";
import type { Outcome } from "./outcome";
import { outcomeOf } from "./outcome";
import type { ResolveOptions } from "./resolve";
import { resolveBinary } from "./resolve";

/** The report levels the binary accepts. */
export type Level = "quiet" | "steps" | "trace" | "debug";

/** Options for {@link run}. */
export interface RunOptions extends ResolveOptions {
	/** Document `param` bindings; a Secret is refused (see below). */
	set?: Record<string, string | number | boolean>;
	/** The browser class the document asks for; raises `light` to `full`. */
	class?: "light" | "full";
	/** The directory imports and host paths resolve under (`--root`). */
	root?: string;
	/**
	 * Hostnames the browser resolves to an IPv4 loopback address, each
	 * `"ADDRESS"` or `"ADDRESS:PORT"` (`--map-host HOST=…`), for example
	 * `{ "app.example.test": "127.0.0.1:8080" }`. Exact hostnames only,
	 * chromium only; the binary refuses anything else as usage.
	 */
	mapHost?: Record<string, string>;
	/**
	 * Mapped hostnames the browser reaches over https through TLS the
	 * run terminates in front of the plain-HTTP port their `mapHost`
	 * entry names (`--tls-host HOST`), for example
	 * `["app.example.test"]` beside `{ "app.example.test": "127.0.0.1:8080" }`.
	 */
	tlsHost?: string[];
	/** The report level (`--level`; default `steps`). */
	level?: Level;
	/** The call's timeout. On expiry the child is interrupted, then killed. */
	timeoutMs: number;
	/** Aborts the call with the same interrupt-then-kill ladder. */
	signal?: AbortSignal;
	/** Extra environment for the child. */
	env?: Record<string, string>;
}

/** What one one-shot run decided, with its records. */
export interface RunResult {
	readonly outcome: Outcome;
	readonly summary: RunDocument["verdict"]["summary"];
	readonly steps: StepRecord[];
	readonly stderr: string;
}

/**
 * Run one KDL document one-shot. The document is piped to
 * `webprobe run --format json`; the stdout must be exactly one JSON
 * document whose verdict exit code equals the process exit code, or
 * the call rejects with ResultContractError and no partial result.
 * Usage exits (6) throw {@link WebprobeUsageError}: no document was
 * judged.
 */
export async function run(
	kdl: string,
	options: RunOptions,
): Promise<RunResult> {
	const binary = await resolveBinary(options);
	const argv = [
		binary.path,
		"run",
		"--format",
		"json",
		"--level",
		options.level ?? "steps",
	];
	if (options.root !== undefined) {
		argv.push("--root", options.root);
	}
	if (options.class !== undefined) {
		argv.push("--class", options.class);
	}
	for (const [host, target] of Object.entries(options.mapHost ?? {})) {
		argv.push("--map-host", `${host}=${target}`);
	}
	for (const host of options.tlsHost ?? []) {
		argv.push("--tls-host", host);
	}
	for (const [name, value] of Object.entries(options.set ?? {})) {
		if (isSecret(value)) {
			// The one-shot --set flag has no secret spelling; secrets reach
			// a run only through the document's own secret sources or a
			// session's set envelope.
			throw new WebprobeUsageError(
				`set {${name}} holds a Secret; the one-shot flag has no secret spelling — ` +
					"use a session's set or a provider answer",
			);
		}
		argv.push("--set", `${name}=${String(value)}`);
	}
	const child = spawn(argv[0], argv.slice(1), {
		stdio: ["pipe", "pipe", "pipe"],
		env: options.env ? { ...process.env, ...options.env } : process.env,
	});
	let stdout = "";
	let stderr = "";
	child.stdout.on("data", (chunk: Buffer) => {
		stdout += chunk.toString("utf8");
	});
	child.stderr.on("data", (chunk: Buffer) => {
		stderr += chunk.toString("utf8");
	});
	const closed = new Promise<{
		code: number | null;
		signal: NodeJS.Signals | null;
	}>((resolve, reject) => {
		child.on("error", (cause: Error) =>
			reject(new WebprobeSpawnError(argv, cause)),
		);
		child.on("close", (code: number | null, signal: NodeJS.Signals | null) =>
			resolve({ code, signal }),
		);
	});
	const timedOut = armTimeout(child, options);
	const aborted = armAbort(child, options);
	try {
		child.stdin?.end(kdl, "utf8");
	} catch {
		// A spawn failure reaches the closed promise; nothing here
		// outranks it.
	}
	const { code, signal } = await closed;
	if (timedOut()) {
		throw new WebprobeTimeoutError(options.timeoutMs);
	}
	if (aborted()) {
		throw new WebprobeAbortError();
	}
	if (code === null) {
		throw new WebprobeError(`webprobe died on ${String(signal)}`);
	}
	const document = parseRunDocument(stdout);
	if (document.verdict.exitCode !== code) {
		throw new ResultContractError(
			`the process exited ${code} but its verdict says ${document.verdict.exitCode}`,
		);
	}
	const leak = document.verdict.summary?.leakScan?.startsWith("hit(") === true;
	const outcome = outcomeOf(code, {
		leak,
		diagnostics: document.steps
			.filter((step) => step.refusal !== null)
			.map((step) =>
				step.refusal === null
					? ""
					: `${step.refusal.source}: ${step.refusal.code}: ${step.refusal.message}`,
			),
		reason: document.verdict.reason,
		name: document.verdict.code ?? document.verdict.reason,
	});
	return {
		outcome,
		summary: document.verdict.summary,
		steps: document.steps,
		stderr,
	};
}

/** The interrupt-then-grace-then-kill ladder. */
const KILL_GRACE_MS = 5000;

function armTimeout(child: ChildProcess, options: RunOptions): () => boolean {
	let expired = false;
	const timer = setTimeout(() => {
		expired = true;
		interrupt(child);
	}, options.timeoutMs);
	child.on("close", () => clearTimeout(timer));
	return () => expired;
}

function armAbort(child: ChildProcess, options: RunOptions): () => boolean {
	let aborted = false;
	if (!options.signal) {
		return () => false;
	}
	const signal = options.signal;
	const onAbort = () => {
		aborted = true;
		interrupt(child);
	};
	if (signal.aborted) {
		aborted = true;
		interrupt(child);
		return () => true;
	}
	signal.addEventListener("abort", onAbort, { once: true });
	child.on("close", () => signal.removeEventListener("abort", onAbort));
	return () => aborted;
}

/** SIGINT first (so the release path runs), then SIGKILL after the grace. */
function interrupt(child: ChildProcess): void {
	child.kill("SIGINT");
	const kill = setTimeout(() => child.kill("SIGKILL"), KILL_GRACE_MS);
	child.on("close", () => clearTimeout(kill));
}
