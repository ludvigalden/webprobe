// The `webprobe session` client: one NDJSON wire, one lease for the
// session's life, released when this process or the pipe dies —
// stdin EOF is the release contract.

import { type ChildProcess, spawn } from "node:child_process";
import { createInterface } from "node:readline";

import {
	ProtocolError,
	ResultContractError,
	WebprobeError,
	WebprobeSpawnError,
	WebprobeTimeoutError,
} from "./errors";
import type { StepRecord } from "./events";
import { isRedacted, stepOf } from "./events";
import { isSecret, type Secret } from "./kdl";
import type { Outcome } from "./outcome";
import { outcomeOf } from "./outcome";
import type { ResolveOptions } from "./resolve";
import { resolveBinary } from "./resolve";
import type { Level } from "./run";

/** Any value a provider may answer with. */
export type Value = string | number | boolean | null;

/** One provider the session's client serves over the callback transport. */
export type ProviderHandler = (
	op: string,
	input: Record<string, Value>,
	context: { signal: AbortSignal },
) => Promise<Value | Secret>;

/** A passthrough wire event (queue, lease, class, flow, accepted, step). */
export interface SessionEvent {
	readonly type: string;
	readonly id: string | null;
	readonly fields: Record<string, unknown>;
}

/** The lease the session holds. */
export interface GrantInfo {
	readonly id: string;
	readonly class: string;
	readonly reservation: {
		readonly memoryMib: number;
		readonly millicores: number;
	};
}

/** One command's counts and elisions, as its result carried them. */
export interface CommandCounts {
	readonly checks: {
		readonly executed: number;
		readonly ok: number;
		readonly fail: number;
		readonly warn: number;
		readonly error: number;
		readonly notRun: number;
	};
}

/** The step that failed or errored a command, as its result named it. */
export interface FailedStep {
	/** The step's 0-based position among the command's step records. */
	readonly index: number;
	/** The step's address, as its `step` event carries it. */
	readonly path: string;
	/** The node the step ran. */
	readonly node: string;
	/** The step's 1-based line in the segment sent, when it has one. */
	readonly line: number | null;
	readonly label: string | null;
	/** `FAIL` or `error`. */
	readonly status: string;
	/** The code that explains the step, when it has one. */
	readonly code: string | null;
}

/** What one session command decided. */
export interface CommandResult {
	readonly id: string;
	readonly outcome: Outcome;
	readonly checks: CommandCounts | null;
	readonly elisions: {
		durationWaits: number;
		optionalMisses: number;
		evalUses: number;
		cellsSkipped: number;
	} | null;
	readonly bindings: string[];
	readonly refusals: string[];
	readonly reason: string;
	readonly durationMs: number;
	readonly vars: Record<string, string> | null;
	/** The first step that failed or errored; null when none did. */
	readonly failedStep: FailedStep | null;
	readonly steps: StepRecord[];
}

/** The end-of-session summary event. */
export interface SessionSummary {
	readonly exitCode: number;
	readonly exitName: string;
	readonly precedenceReason: string;
	readonly commands: {
		readonly total: number;
		readonly byStatus: Readonly<Record<string, number>>;
	};
	readonly leakScan: string | null;
	readonly checksExecuted: number;
}

/**
 * The background tripwires a session runs every segment under, keyed
 * as the wire's `guard` object (snake_case on the wire: `page_error`,
 * `csp_violation`). Absent keys keep the header defaults.
 */
export interface SessionGuard {
	console?: "fail" | "warn" | "off";
	pageError?: "fail" | "warn" | "off";
	cspViolation?: "fail" | "warn" | "off";
	external?: "block" | "record" | "allow";
}

/** Options for {@link openSession}. */
export interface SessionOptions extends ResolveOptions {
	class?: "light" | "full";
	reserve?: { memoryMib?: number; cores?: number };
	root?: string;
	label?: string;
	level?: Level;
	/** The certificate stance of the session's default context. */
	ignoreHttpsErrors?: boolean;
	/** The background tripwires every segment runs under. */
	guard?: SessionGuard;
	/**
	 * Static roots served for the session's life, name to directory
	 * resolved under the session root; the origin binds as the name,
	 * spelled as a document's: `my-site`.
	 */
	serve?: Record<string, string>;
	/** The session's wall-clock budget, sent as the init timeout. */
	timeoutMs: number;
	/** The default per-command timeout (default 120000 ms). */
	commandTimeoutMs?: number;
	/** Provider names this client serves over the callback transport. */
	providers?: Record<string, ProviderHandler>;
	/** Every event, for queue/step/flow passthrough. */
	onEvent?: (event: SessionEvent) => void;
}

/** Values as the wire binds them, each {@link Secret} in its envelope. */
function enveloped(
	values: Record<string, string | number | boolean | Secret>,
): Record<string, unknown> {
	const bound: Record<string, unknown> = {};
	for (const [name, value] of Object.entries(values)) {
		bound[name] = isSecret(value)
			? { secret: true, value: value.value }
			: value;
	}
	return bound;
}

/** A live session: one browser, one lease, serial commands. */
export interface Session {
	readonly grant: GrantInfo;
	readonly artifacts: string;
	run(
		kdl: string,
		options?: {
			/** Names to bind, spelled as a document's: `user-name`. */
			set?: Record<string, string | number | boolean | Secret>;
			/**
			 * The `as=` name of the capture to take as this command's
			 * output: the result's capture elements of that name carry
			 * `output: true` (capability `run.output`).
			 */
			output?: string;
			/**
			 * Request headers every page this command uses sends with its
			 * requests, to any origin, until the command ends (capability
			 * `run.headers`). The segment's own `extra-headers` win. Requests
			 * of workers and of frames from another site do not carry them.
			 */
			headers?: Record<string, string | number | boolean | Secret>;
			/**
			 * Start from clean state, as after a `reset` (capability
			 * `run.reset`).
			 */
			reset?: boolean;
			timeoutMs?: number;
			/**
			 * Cancels the command when it aborts: its result comes back
			 * interrupted, and the session goes on. One that is aborted
			 * already sends nothing, and the call rejects with its reason.
			 */
			signal?: AbortSignal;
		},
	): Promise<CommandResult>;
	op(
		name: string,
		args: Record<string, unknown>,
		options?: { as?: string; timeoutMs?: number },
	): Promise<CommandResult>;
	/** Read back persisted names: those a segment or a `run` bound with `set`. */
	vars(...names: string[]): Promise<Record<string, string>>;
	close(): Promise<SessionSummary>;
	[Symbol.asyncDispose](): Promise<void>;
}

const DEFAULT_COMMAND_TIMEOUT_MS = 120_000;
const KILL_GRACE_MS = 5000;
const CLOSE_TIMEOUT_MS = 30_000;

/** Open one session; resolves on `ready` (the lease is held, the browser is up). */
export async function openSession(options: SessionOptions): Promise<Session> {
	const binary = await resolveBinary(options);
	const child = spawn(binary.path, ["session"], {
		stdio: ["pipe", "pipe", "pipe"],
	});
	// Belt-and-braces: the pipe, not this handler, is the release
	// contract (the child is not detached, so the OS closes stdin when
	// this process dies by any cause).
	const release = closeStdinOf(child);
	process.on("exit", release);
	child.on("close", () => process.off("exit", release));
	const wire = new WireClient(child);
	const hello = await wire.next("hello", options.timeoutMs);
	const versions = hello["versions"];
	if (!Array.isArray(versions) || !versions.includes(1)) {
		await wire.teardown();
		throw new ProtocolError(
			`hello offers versions ${JSON.stringify(versions)}, not 1`,
		);
	}
	const init: Record<string, unknown> = {
		v: 1,
		id: "init",
		type: "init",
		version: 1,
		providers: Object.keys(options.providers ?? {}),
		timeout_ms: options.timeoutMs,
	};
	if (options.class !== undefined) init["class"] = options.class;
	if (options.reserve !== undefined) {
		init["reserve"] = {
			memory_mib: options.reserve.memoryMib,
			cores: options.reserve.cores,
		};
	}
	if (options.root !== undefined) init["root"] = options.root;
	if (options.label !== undefined) init["label"] = options.label;
	if (options.level !== undefined) init["level"] = options.level;
	if (options.ignoreHttpsErrors !== undefined) {
		init["ignore_https_errors"] = options.ignoreHttpsErrors;
	}
	if (options.guard !== undefined) {
		const guard: Record<string, unknown> = {};
		if (options.guard.console !== undefined) {
			guard["console"] = options.guard.console;
		}
		if (options.guard.pageError !== undefined) {
			guard["page_error"] = options.guard.pageError;
		}
		if (options.guard.cspViolation !== undefined) {
			guard["csp_violation"] = options.guard.cspViolation;
		}
		if (options.guard.external !== undefined) {
			guard["external"] = options.guard.external;
		}
		init["guard"] = guard;
	}
	if (options.serve !== undefined) init["serve"] = options.serve;
	const session = new LiveSession(
		wire,
		options,
		new Set(
			Array.isArray(hello["capabilities"]) ? hello["capabilities"] : [],
		),
	);
	wire.send(init);
	// A refused init answers with a `result` for the init id, not a
	// `ready`; surface its refusals instead of waiting out the timeout.
	const refused = new Promise<never>((_, reject) => {
		wire.listen((type, id, fields) => {
			if (type === "result" && id === "init") {
				const refusals = Array.isArray(fields["refusals"])
					? fields["refusals"].map(String).join("; ")
					: String(fields["reason"] ?? "the session refused the init");
				reject(new WebprobeError(`init refused: ${refusals}`));
			}
		});
	});
	const ready = await Promise.race([
		wire.next("ready", options.timeoutMs),
		refused,
	]);
	const grant = ready["grant"];
	const artifacts = ready["artifacts"];
	if (
		typeof grant !== "object" ||
		grant === null ||
		typeof artifacts !== "string"
	) {
		await wire.teardown();
		throw new ResultContractError(
			"the ready event names no grant or artifacts",
		);
	}
	session.opened(grantOf(grant as Record<string, unknown>), artifacts);
	return session;
}

function grantOf(grant: Record<string, unknown>): GrantInfo {
	const id = grant["id"];
	const cls = grant["class"];
	const reservation = grant["reservation"];
	if (
		typeof id !== "string" ||
		typeof cls !== "string" ||
		typeof reservation !== "object" ||
		reservation === null
	) {
		throw new ResultContractError("the ready event's grant is malformed");
	}
	const memory = (reservation as Record<string, unknown>)["memory_mib"];
	const cores = (reservation as Record<string, unknown>)["millicores"];
	if (typeof memory !== "number" || typeof cores !== "number") {
		throw new ResultContractError("the ready event's reservation is malformed");
	}
	return {
		id,
		class: cls,
		reservation: { memoryMib: memory, millicores: cores },
	};
}

/** The child's stdin; the spawn always asks for a pipe. */
function stdinOf(child: ChildProcess): import("node:stream").Writable {
	const stream = child.stdin;
	if (stream === null) {
		throw new WebprobeSpawnError(
			[child.spawnfile],
			"the session's stdin pipe is gone",
		);
	}
	return stream;
}

function closeStdinOf(child: ChildProcess): () => void {
	return () => {
		child.stdin?.end();
	};
}

/** The reading half of the wire: lines in, events out, by type. */
class WireClient {
	private seq = 0;
	private readonly waiters: {
		type: string;
		resolve: (fields: Record<string, unknown>) => void;
		reject: (error: Error) => void;
		timer: NodeJS.Timeout;
	}[] = [];
	private readonly listeners: ((
		type: string,
		id: string | null,
		fields: Record<string, unknown>,
	) => void)[] = [];
	/** Why the session is over, once it is. */
	ended: Error | null = null;

	constructor(private readonly child: ChildProcess) {
		const stdout = child.stdout;
		if (stdout === null) {
			throw new WebprobeSpawnError(
				[child.spawnfile],
				"the session's stdout pipe is gone",
			);
		}
		const lines = createInterface({ input: stdout });
		lines.on("line", (line) => {
			try {
				this.onLine(line);
			} catch (cause) {
				this.fail(cause instanceof Error ? cause : new Error(String(cause)));
			}
		});
		// A write that meets a process gone: its exit says why.
		child.stdin?.on("error", () => undefined);
		child.on("close", (code) => {
			this.fail(
				new ProtocolError(`the session process exited (${String(code)})`),
			);
		});
		child.on("error", (cause) => {
			this.fail(new WebprobeSpawnError([this.child.spawnfile], cause));
		});
	}

	onLine(line: string): void {
		if (line.trim() === "") return;
		let parsed: unknown;
		try {
			parsed = JSON.parse(line);
		} catch {
			this.fail(new ProtocolError(`a line is not JSON: ${line.slice(0, 120)}`));
			return;
		}
		if (typeof parsed !== "object" || parsed === null) {
			this.fail(new ProtocolError("a line is not an object"));
			return;
		}
		const event = parsed as Record<string, unknown>;
		if (event["v"] !== 1) {
			this.fail(
				new ProtocolError(`an event carries v ${String(event["v"])}, not 1`),
			);
			return;
		}
		const seq = isRedacted(event["seq"]) ? this.seq + 1 : event["seq"];
		if (typeof seq !== "number" || seq !== this.seq + 1) {
			this.fail(
				new ProtocolError(
					`an event carries seq ${String(seq)}, expected ${this.seq + 1}`,
				),
			);
			return;
		}
		this.seq = seq;
		const type = event["type"];
		const id = event["id"];
		if (typeof type !== "string" || (id !== null && typeof id !== "string")) {
			this.fail(
				new ProtocolError("an event names no type or carries a bad id"),
			);
			return;
		}
		for (const listener of [...this.listeners]) {
			listener(type, id, event);
		}
		const waiter = this.waiters.find((entry) => entry.type === type);
		if (waiter) {
			clearTimeout(waiter.timer);
			this.waiters.splice(this.waiters.indexOf(waiter), 1);
			waiter.resolve(event);
		}
		if (type === "protocol-error") {
			this.fail(
				new ProtocolError(
					String(event["reason"] ?? "the session reported a protocol error"),
				),
			);
		}
	}

	/** Await the next event of one type, with a timeout. */
	next(type: string, timeoutMs: number): Promise<Record<string, unknown>> {
		if (this.ended) return Promise.reject(this.ended);
		return new Promise((resolve, reject) => {
			const timer = setTimeout(() => {
				const entry = this.waiters.find((candidate) => candidate.type === type);
				if (entry) this.waiters.splice(this.waiters.indexOf(entry), 1);
				reject(new WebprobeTimeoutError(timeoutMs));
			}, timeoutMs);
			this.waiters.push({ type, resolve, reject, timer });
		});
	}

	listen(
		listener: (
			type: string,
			id: string | null,
			fields: Record<string, unknown>,
		) => void,
	): void {
		this.listeners.push(listener);
	}

	send(message: Record<string, unknown>): void {
		const stdin = stdinOf(this.child);
		if (this.ended || !stdin.writable) return;
		stdin.write(`${JSON.stringify(message)}\n`);
	}

	/** End the session: close stdin (the release path) and kill on grace. */
	teardown(): Promise<void> {
		return new Promise((resolve) => {
			try {
				this.child.stdin?.end();
			} catch {
				// Already gone.
			}
			const kill = setTimeout(() => this.child.kill("SIGKILL"), KILL_GRACE_MS);
			this.child.on("close", () => {
				clearTimeout(kill);
				resolve();
			});
			// A dead child never fires close again if it already ended.
			if (
				this.child.killed ||
				this.child.exitCode !== null ||
				this.child.signalCode !== null
			) {
				clearTimeout(kill);
				resolve();
			}
		});
	}

	fail(error: Error): void {
		if (this.ended) return;
		this.ended = error;
		for (const waiter of this.waiters.splice(0)) {
			clearTimeout(waiter.timer);
			waiter.reject(error);
		}
		for (const listener of this.listeners.splice(0)) {
			listener("__ended__", null, { error });
		}
	}
}

class LiveSession implements Session {
	grant: GrantInfo = {
		id: "",
		class: "",
		reservation: { memoryMib: 0, millicores: 0 },
	};
	artifacts = "";
	private ordinal = 0;
	private fatal: Outcome | null = null;
	private readonly pending = new Map<
		string,
		{
			resolve: (result: CommandResult) => void;
			reject: (error: Error) => void;
			steps: StepRecord[];
			timer: NodeJS.Timeout;
			/** Aborts what its provider calls wait on once it is over. */
			over: AbortController;
		}
	>();
	/** Cancels sent, whose own `result` lines answer no command. */
	private readonly cancels = new Set<string>();
	private summary: SessionSummary | null = null;

	constructor(
		private readonly wire: WireClient,
		private readonly options: SessionOptions,
		private readonly capabilities: ReadonlySet<unknown>,
	) {
		wire.listen((type, id, fields) => this.onEvent(type, id, fields));
	}

	opened(grant: GrantInfo, artifacts: string): void {
		this.grant = grant;
		this.artifacts = artifacts;
	}

	private onEvent(
		type: string,
		id: string | null,
		fields: Record<string, unknown>,
	): void {
		if (type === "__ended__") {
			const error = fields["error"];
			for (const entry of this.pending.values()) {
				clearTimeout(entry.timer);
				entry.over.abort();
				entry.reject(
					error instanceof Error
						? error
						: new ProtocolError("the session ended"),
				);
			}
			this.pending.clear();
			return;
		}
		this.options.onEvent?.({ type, id, fields });
		if (type === "step" && id !== null) {
			const entry = this.pending.get(id);
			if (entry) {
				entry.steps.push(stepOf(fields));
			}
			return;
		}
		if (type === "provider_call") {
			void this.answer(id, fields);
			return;
		}
		if (type === "result" && id !== null) {
			const entry = this.pending.get(id);
			if (!entry && this.cancels.has(id)) return;
			if (!entry) {
				void this.wire.teardown();
				return;
			}
			const result = commandResult(id, fields, entry.steps);
			clearTimeout(entry.timer);
			this.pending.delete(id);
			entry.over.abort();
			entry.resolve(result);
			if (result.outcome.kind === "infra") {
				this.fatal = result.outcome;
			}
			return;
		}
		if (type === "summary") {
			this.summary = summaryOf(fields);
		}
	}

	private async answer(
		id: string | null,
		fields: Record<string, unknown>,
	): Promise<void> {
		const call = fields["call"];
		const provider = fields["provider"];
		const op = fields["op"];
		const deadline = fields["deadline_ms"];
		const handler = this.options.providers?.[String(provider)];
		if (
			typeof call !== "string" ||
			typeof op !== "string" ||
			handler === undefined
		) {
			this.wire.send({
				v: 1,
				type: "provide",
				call: String(call ?? ""),
				ok: false,
				error: {
					code: "no-handler",
					message: `no handler serves provider ${String(provider)}`,
				},
			});
			return;
		}
		const input: Record<string, Value> = {};
		const raw = fields["input"];
		if (typeof raw === "object" && raw !== null) {
			for (const [name, value] of Object.entries(
				raw as Record<string, unknown>,
			)) {
				if (
					value !== null &&
					typeof value !== "string" &&
					typeof value !== "number" &&
					typeof value !== "boolean"
				) {
					this.wire.send({
						v: 1,
						type: "provide",
						call,
						ok: false,
						error: { code: "bad-input", message: `input ${name} is no scalar` },
					});
					return;
				}
				input[name] = value;
			}
		}
		const over = this.pending.get(id ?? "")?.over.signal;
		const late = AbortSignal.timeout(
			typeof deadline === "number" ? deadline : 30_000,
		);
		const signal = over ? AbortSignal.any([late, over]) : late;
		try {
			const value = await handler(op, input, { signal });
			// The command is over: nothing waits for the answer.
			if (over?.aborted) return;
			this.wire.send({
				v: 1,
				type: "provide",
				call,
				ok: true,
				value: isSecret(value) ? value.value : value,
				secret: isSecret(value),
			});
		} catch (cause) {
			if (over?.aborted) return;
			this.wire.send({
				v: 1,
				type: "provide",
				call,
				ok: false,
				error: { code: "handler-failed", message: String(cause) },
			});
		}
	}

	private async command(
		message: Record<string, unknown>,
		timeoutMs: number | undefined,
		signal?: AbortSignal,
	): Promise<CommandResult> {
		if (this.fatal !== null) {
			const name =
				this.fatal.kind === "infra" ? this.fatal.name : this.fatal.kind;
			throw new WebprobeError(`the session is gone (infra: ${name})`);
		}
		if (this.wire.ended) throw this.wire.ended;
		this.ordinal += 1;
		const id = `c${this.ordinal}`;
		const budget =
			timeoutMs ?? this.options.commandTimeoutMs ?? DEFAULT_COMMAND_TIMEOUT_MS;
		signal?.throwIfAborted();
		// Cancel at the next step boundary, then escalate: a session that
		// answers no cancel is torn down.
		const cancel = (unanswered: () => Error) => {
			// The signal and the timeout may both come: one cancel is enough.
			if (this.cancels.has(`t${id}`)) return;
			this.cancels.add(`t${id}`);
			this.wire.send({ v: 1, id: `t${id}`, type: "cancel", target: id });
			// Commands are answered in order, so the grace runs only while
			// no earlier one is still at work.
			const next = () => this.pending.keys().next().value === id;
			let waited = next();
			const check = () => {
				const entry = this.pending.get(id);
				if (!entry) return;
				if (!waited) {
					waited = next();
					setTimeout(check, KILL_GRACE_MS).unref();
					return;
				}
				clearTimeout(entry.timer);
				this.pending.delete(id);
				entry.over.abort();
				entry.reject(unanswered());
				this.wire.fail(
					new WebprobeError(
						"the session is over: a command answered no cancel",
					),
				);
				void this.wire.teardown();
			};
			setTimeout(check, KILL_GRACE_MS).unref();
		};
		const onAbort = () =>
			cancel(() => new WebprobeError("the aborted command answered no cancel"));
		let result: CommandResult;
		try {
			result = await new Promise<CommandResult>((resolve, reject) => {
				const timer = setTimeout(
					() => cancel(() => new WebprobeTimeoutError(budget)),
					budget,
				);
				this.pending.set(id, {
					resolve,
					reject,
					steps: [],
					timer,
					over: new AbortController(),
				});
				this.wire.send({ v: 1, id, ...message });
				signal?.addEventListener("abort", onAbort, { once: true });
			});
		} finally {
			signal?.removeEventListener("abort", onAbort);
		}
		if (result.outcome.kind === "infra") {
			this.fatal = result.outcome;
		}
		return result;
	}

	run(
		kdl: string,
		options?: {
			set?: Record<string, string | number | boolean | Secret>;
			output?: string;
			headers?: Record<string, string | number | boolean | Secret>;
			reset?: boolean;
			timeoutMs?: number;
			signal?: AbortSignal;
		},
	): Promise<CommandResult> {
		const message: Record<string, unknown> = {
			type: "run",
			kdl,
			set: enveloped(options?.set ?? {}),
		};
		// An older binary skips a key it does not know, so the command would
		// run without its headers, or in the state the last one left.
		for (const field of ["output", "headers", "reset"] as const) {
			if (
				options?.[field] !== undefined &&
				options[field] !== false &&
				!this.capabilities.has(`run.${field}`)
			) {
				return Promise.reject(
					new WebprobeError(
						`this webprobe binary does not offer run.${field}; update it`,
					),
				);
			}
		}
		if (options?.output !== undefined) message["output"] = options.output;
		if (options?.headers !== undefined) {
			message["headers"] = enveloped(options.headers);
		}
		if (options?.reset !== undefined) message["reset"] = options.reset;
		return this.command(message, options?.timeoutMs, options?.signal);
	}

	op(
		name: string,
		args: Record<string, unknown>,
		options?: { as?: string; timeoutMs?: number },
	): Promise<CommandResult> {
		// The capture's name is a field of the step, as in a document.
		const message: Record<string, unknown> = {
			type: "op",
			op: name,
			args: options?.as === undefined ? args : { ...args, as: options.as },
		};
		return this.command(message, options?.timeoutMs);
	}

	async vars(...names: string[]): Promise<Record<string, string>> {
		const result = await this.command({ type: "vars", names }, undefined);
		if (result.vars === null) {
			throw new ResultContractError("a vars result named no vars");
		}
		return result.vars;
	}

	async close(): Promise<SessionSummary> {
		this.wire.send({ v: 1, id: `c${this.ordinal + 1}`, type: "close" });
		const summary = this.summary;
		if (summary || this.wire.ended) {
			await this.wire.teardown();
			if (summary) return summary;
			throw this.wire.ended;
		}
		const awaited = await this.wire.next("summary", CLOSE_TIMEOUT_MS);
		const parsed = summaryOf(awaited);
		await this.wire.teardown();
		return parsed;
	}

	async [Symbol.asyncDispose](): Promise<void> {
		await this.close().catch(() => undefined);
	}
}

/** One `result` event as a typed command result. */
function commandResult(
	id: string,
	fields: Record<string, unknown>,
	steps: StepRecord[],
): CommandResult {
	const status = fields["status"];
	const code = fields["code"];
	const reason =
		fields["precedence_reason"] ?? fields["reason"] ?? fields["refusals"];
	if (typeof status !== "string" || typeof code !== "number") {
		throw new ResultContractError("a result event names no status or code");
	}
	const refusals = Array.isArray(fields["refusals"])
		? fields["refusals"].map(String)
		: [];
	const leak = typeof fields["leak"] === "boolean" ? fields.leak : false;
	const outcome = outcomeOf(code, {
		leak,
		diagnostics: refusals,
		reason: typeof reason === "string" ? reason : "",
		name: typeof reason === "string" ? reason : "",
	});
	const counts = fields["counts"];
	const elisions = fields["elisions"];
	const vars = fields["vars"];
	return {
		id,
		failedStep: failedStepOf(fields["failed_step"]),
		outcome,
		checks:
			typeof counts === "object" && counts !== null
				? countsOf(counts as Record<string, unknown>)
				: null,
		elisions:
			typeof elisions === "object" && elisions !== null
				? elisionsOf(elisions as Record<string, unknown>)
				: null,
		bindings: Array.isArray(fields["bindings"])
			? fields["bindings"].map(String)
			: [],
		refusals,
		reason: typeof reason === "string" ? reason : "",
		durationMs:
			typeof fields["duration_ms"] === "number" ? fields["duration_ms"] : 0,
		vars:
			typeof vars === "object" && vars !== null
				? Object.fromEntries(
						Object.entries(vars as Record<string, unknown>).map(
							([name, value]) => [name, String(value)],
						),
					)
				: null,
		steps,
	};
}

function failedStepOf(value: unknown): FailedStep | null {
	if (typeof value !== "object" || value === null) return null;
	const step = value as Record<string, unknown>;
	if (
		typeof step["index"] !== "number" ||
		typeof step["path"] !== "string" ||
		typeof step["node"] !== "string" ||
		typeof step["status"] !== "string"
	) {
		return null;
	}
	return {
		index: step["index"],
		path: step["path"],
		node: step["node"],
		line: typeof step["line"] === "number" ? step["line"] : null,
		label: typeof step["label"] === "string" ? step["label"] : null,
		status: step["status"],
		code: typeof step["code"] === "string" ? step["code"] : null,
	};
}

function countsOf(counts: Record<string, unknown>): CommandCounts | null {
	const checks = counts["checks"];
	if (typeof checks !== "object" || checks === null) return null;
	const of = (key: string): number => {
		const value = (checks as Record<string, unknown>)[key];
		return typeof value === "number" ? value : 0;
	};
	return {
		checks: {
			executed: of("executed"),
			ok: of("ok"),
			fail: of("fail"),
			warn: of("warn"),
			error: of("error"),
			notRun: of("not_run"),
		},
	};
}

function elisionsOf(
	elisions: Record<string, unknown>,
): CommandResult["elisions"] {
	const of = (key: string): number => {
		const value = elisions[key];
		return typeof value === "number" ? value : 0;
	};
	return {
		durationWaits: of("duration_waits"),
		optionalMisses: of("optional_misses"),
		evalUses: of("eval_uses"),
		cellsSkipped: of("matrix_cells_skipped"),
	};
}

function summaryOf(fields: Record<string, unknown>): SessionSummary {
	const exitCode = fields["exit_code"];
	const exitName = fields["exit_name"];
	if (typeof exitCode !== "number" || typeof exitName !== "string") {
		throw new ResultContractError("the summary names no exit code");
	}
	const commands = fields["commands"];
	const byStatus =
		typeof commands === "object" &&
		commands !== null &&
		typeof (commands as Record<string, unknown>)["by_status"] === "object"
			? ((commands as Record<string, unknown>)["by_status"] as Record<
					string,
					number
				>)
			: {};
	return {
		exitCode,
		exitName,
		precedenceReason:
			typeof fields["precedence_reason"] === "string"
				? fields["precedence_reason"]
				: "",
		commands: {
			total:
				typeof commands === "object" &&
				commands !== null &&
				typeof (commands as Record<string, unknown>)["total"] === "number"
					? ((commands as Record<string, unknown>)["total"] as number)
					: 0,
			byStatus,
		},
		leakScan:
			typeof fields["leak_scan"] === "string" ? fields["leak_scan"] : null,
		checksExecuted:
			typeof fields["counts"] === "object" && fields["counts"] !== null
				? (countsOf(fields["counts"] as Record<string, unknown>)?.checks
						.executed ?? 0)
				: 0,
	};
}
