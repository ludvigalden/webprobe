// probeTest, sessionSuite and step: webprobe documents and sessions
// as vitest tests, driving the real binary.

import type {
	CommandResult,
	Outcome,
	RunOptions,
	Session,
	SessionOptions,
} from "@ludvigalden/webprobe-core";

import { openSession, run } from "@ludvigalden/webprobe-core";
import { afterAll, beforeAll, describe, test } from "vitest";

import { assertCommand, assertOutcome } from "./matchers";

/** Options for {@link probeTest}: run options plus an expected kind. */
export interface ProbeTestOptions extends RunOptions {
	/**
	 * The outcome kind the test asserts (default `pass`). A negative
	 * test pins, say, `fail` or `infra`.
	 */
	expect?: Outcome["kind"];
}

/**
 * Register one vitest test that runs one webprobe document one-shot
 * against the real binary. FAIL steps surface as assertion failures
 * naming the step, the observed and the expected value; error, infra
 * and interrupted outcomes fail the test as errors, so a host fault
 * never reads as a page defect; a vacuous run fails.
 */
export function probeTest(
	name: string,
	kdl: string | (() => string),
	options: ProbeTestOptions,
): void {
	test(
		name,
		async () => {
			const document = typeof kdl === "function" ? kdl() : kdl;
			const result = await run(document, options);
			assertOutcome(result, options.expect);
		},
		options.timeoutMs + 60_000,
	);
}

/** Options for {@link step}. */
export interface StepOptions {
	/**
	 * A setup step may execute no check (navigate, fill, capture); any
	 * other step that executes no check fails the test.
	 */
	setup?: boolean;
	/** Per-command timeout override. */
	timeoutMs?: number;
}

/**
 * A suite's session handle. The methods delegate to the live session,
 * which exists from the suite's `beforeAll` to its `afterAll`; they
 * are valid only inside a step callback.
 */
export type SuiteSession = Session;

/**
 * Open one session for the suite (one lease, one browser for its
 * whole life), map each {@link step} to one vitest test, and close
 * the session in `afterAll` whatever happened. The body receives the
 * session handle; a step closes over it:
 *
 * ```ts
 * sessionSuite("checkout", options, (s) => {
 *   step("open", () => s.run(`goto "/"`), { setup: true });
 *   step("heading", () => s.run(kdl`text "role=heading" as=h
 * expect "\${h}" eq "Checkout"`));
 * });
 * ```
 */
export function sessionSuite(
	name: string,
	options: SessionOptions,
	body: (session: SuiteSession) => void,
): void {
	describe(name, () => {
		let live: Session | null = null;
		const handle: SuiteSession = {
			get grant() {
				return need(live).grant;
			},
			get artifacts() {
				return need(live).artifacts;
			},
			run: (kdl, runOptions) => need(live).run(kdl, runOptions),
			op: (name2, args, opOptions) => need(live).op(name2, args, opOptions),
			vars: (...names) => need(live).vars(...names),
			close: () => need(live).close(),
			[Symbol.asyncDispose]: async () => {
				await need(live)[Symbol.asyncDispose]();
			},
		};
		beforeAll(async () => {
			live = await openSession(options);
		}, options.timeoutMs + 60_000);
		afterAll(async () => {
			await live?.close();
			live = null;
		});
		stack.push(handle);
		try {
			body(handle);
		} finally {
			stack.pop();
		}
	});
}

function need(live: Session | null): Session {
	if (live === null) {
		throw new Error(
			"the session exists only inside a step or hook of its suite",
		);
	}
	return live;
}

// Each registering sessionSuite pushes its handle while its body
// registers steps, so a step binds to its own suite even when suites
// nest.
const stack: SuiteSession[] = [];

/**
 * Register one segment as one vitest test inside a
 * {@link sessionSuite}. The callback receives the suite's session and
 * returns the command's result; the command's checks decide the test.
 */
export function step(
	name: string,
	fn: (session: SuiteSession) => Promise<CommandResult>,
	options: StepOptions = {},
): void {
	const session = stack[stack.length - 1];
	if (session === undefined) {
		throw new Error(
			`step(${JSON.stringify(name)}) runs inside a sessionSuite body`,
		);
	}
	test(
		name,
		async () => {
			const result = await fn(session);
			assertCommand(result, options.setup === true);
		},
		options.timeoutMs ? options.timeoutMs + 60_000 : 180_000,
	);
}
