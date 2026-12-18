// @ludvigalden/webprobe-core: typed JavaScript over the webprobe
// binary — resolution, one-shot runs, live sessions, KDL templating.

export type { BinarySource } from "./errors";
export {
	BinaryResolutionError,
	BinaryVersionError,
	CliContractError,
	KdlTemplateError,
	ProtocolError,
	ResultContractError,
	WebprobeAbortError,
	WebprobeError,
	WebprobeSpawnError,
	WebprobeTimeoutError,
	WebprobeUsageError,
} from "./errors";
export type {
	NoteRecord,
	RunDocument,
	RunSummary,
	StepRecord,
	VerdictRecord,
} from "./events";
export {
	parseRunDocument,
	SCHEMA_VERSION,
	stepOf,
} from "./events";
export { isSecret, kdl, quote, Secret } from "./kdl";
export type { Outcome } from "./outcome";
export { outcomeOf } from "./outcome";
export type { ResolvedBinary, ResolveOptions } from "./resolve";
export {
	BINARY_PATH_ENV,
	resolveBinary,
	SUPPORTED_BINARY_RANGE,
} from "./resolve";
export type { Level, RunOptions, RunResult } from "./run";
export { run } from "./run";
export type {
	CommandCounts,
	CommandResult,
	FailedStep,
	GrantInfo,
	ProviderHandler,
	Session,
	SessionEvent,
	SessionOptions,
	SessionSummary,
	Value,
} from "./session";
export { openSession } from "./session";
