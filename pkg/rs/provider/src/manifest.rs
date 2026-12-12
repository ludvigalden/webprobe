//! The provider manifest: the consumer-owned file declaring each
//! provider's command, environment allowlist, call timeout and secret
//! rules, each command source of secrets the same way, and the
//! containment a command must satisfy.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The one word of a secret source's command that receives the key a
/// `secret` reference names. It stands as a whole argument, never
/// inside a longer word, so a key can never splice itself into a flag.
pub const PLACEHOLDER: &str = "{secret}";

/// The source names the built-in sources own: a command source may not
/// take either, since a reference of that name never reaches it.
pub const RESERVED: [&str; 2] = ["op", "env"];

/// One provider as its manifest declares it, its command resolved to
/// the program the subprocess runs.
#[derive(Clone, Debug)]
pub struct Provider {
    pub name: String,
    /// The resolved program the first command word names.
    pub program: PathBuf,
    /// The words after the program, verbatim.
    pub args: Vec<String>,
    /// The environment variables the provider receives beyond the
    /// `PATH`/`HOME`/`LANG` base.
    pub env_pass: Vec<String>,
    /// The per-call timeout the manifest declares, if it does.
    pub timeout_ms: Option<u64>,
    /// The ops whose answers are always secret.
    pub secret_ops: Vec<String>,
    /// The ops the manifest declares, when it declares a set.
    pub ops: Option<Vec<String>>,
}

/// One command source of secrets as its manifest declares it: a program
/// started once per reference, answering the secret on its standard
/// output.
#[derive(Clone, Debug)]
pub struct SecretSource {
    pub name: String,
    /// The resolved program the first command word names.
    pub program: PathBuf,
    /// The words after the program, one of them the placeholder.
    pub args: Vec<String>,
    /// The environment variables the source receives beyond the
    /// `PATH`/`HOME`/`LANG` base.
    pub env_pass: Vec<String>,
    /// The bound each resolution has, if the manifest declares one.
    pub timeout_ms: Option<u64>,
}

impl SecretSource {
    /// The command the source runs for one key: its words with the
    /// placeholder replaced.
    pub fn argv(&self, key: &str) -> Vec<String> {
        self.args
            .iter()
            .map(|word| {
                if word == PLACEHOLDER {
                    key.to_owned()
                } else {
                    word.clone()
                }
            })
            .collect()
    }
}

/// One manifest's declarations, by name.
#[derive(Clone, Debug, Default)]
pub struct Manifest {
    providers: BTreeMap<String, Provider>,
    sources: BTreeMap<String, SecretSource>,
    /// The manifest's own path, the directory relative command words
    /// resolve against.
    pub path: PathBuf,
}

impl Manifest {
    /// Every declared provider name, sorted.
    pub fn names(&self) -> Vec<String> {
        self.providers.keys().cloned().collect()
    }

    /// One provider's declaration.
    pub fn get(&self, name: &str) -> Option<&Provider> {
        self.providers.get(name)
    }

    /// Every declared command source of secrets, sorted.
    pub fn sources(&self) -> Vec<String> {
        self.sources.keys().cloned().collect()
    }

    /// One command source's declaration.
    pub fn source(&self, name: &str) -> Option<&SecretSource> {
        self.sources.get(name)
    }
}

/// One declaration as the reading produced it, before validation.
#[derive(Clone, Debug)]
pub struct RawDecl {
    pub name: String,
    pub command: Vec<String>,
    pub env_pass: Vec<String>,
    pub timeout_ms: Option<u64>,
    pub secret_ops: Vec<String>,
    pub ops: Option<Vec<String>>,
}

/// One command source of secrets as the reading produced it, before
/// validation.
#[derive(Clone, Debug)]
pub struct RawSource {
    pub name: String,
    pub command: Vec<String>,
    pub env_pass: Vec<String>,
    pub timeout_ms: Option<u64>,
}

/// How a run found its manifest, in discovery order.
#[derive(Clone, Debug)]
pub enum Source {
    /// The `--providers` flag.
    Flag(PathBuf),
    /// `$WEBPROBE_PROVIDERS`.
    Env(PathBuf),
    /// `<root>/webprobe-providers.kdl`, present because it exists.
    Root(PathBuf),
}

impl Source {
    /// The manifest's path.
    pub fn path(&self) -> &Path {
        match self {
            Source::Flag(path) | Source::Env(path) | Source::Root(path) => path,
        }
    }
}

/// The environment variable naming a manifest.
pub const ENV: &str = "WEBPROBE_PROVIDERS";

/// The manifest file's default name inside the document root.
pub const FILE_NAME: &str = "webprobe-providers.kdl";

/// Discover the manifest: the flag, then the environment, then the
/// document root's own file — first hit wins, no merging. The explicit
/// sources are returned whether or not they exist (a caller that was
/// pointed at a manifest must be told the pointee is wrong, never
/// silently ignored); the root default only when the file stands.
pub fn discover(flag: Option<&Path>, root: &Path) -> Option<Source> {
    if let Some(flag) = flag {
        return Some(Source::Flag(flag.to_path_buf()));
    }
    if let Some(env) = std::env::var_os(ENV) {
        return Some(Source::Env(PathBuf::from(env)));
    }
    let at = root.join(FILE_NAME);
    at.is_file().then_some(Source::Root(at))
}

/// Validate the declarations a reading produced: every command resolves
/// to one program, relative words inside the document root after
/// realpath, bare words on `PATH`, absolute paths refused. Every
/// violation is returned, one message per declaration.
pub fn validate(
    source: &Source,
    root: &Path,
    decls: &[RawDecl],
    sources: &[RawSource],
) -> Result<Manifest, Vec<String>> {
    let root_real = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let dir = source
        .path()
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let mut problems = Vec::new();
    let mut providers = BTreeMap::new();
    for decl in decls {
        let mut command = decl.command.iter();
        let Some(first) = command.next() else {
            problems.push(format!(
                "provider `{}` declares an empty command",
                decl.name
            ));
            continue;
        };
        if providers.contains_key(&decl.name) {
            // A name names one program, for providers as for secret
            // sources: a second declaration would quietly take the
            // first one's place.
            problems.push(format!(
                "provider `{}` is declared twice; a name names one program",
                decl.name
            ));
            continue;
        }
        match program_of(&root_real, &dir, first) {
            Ok(program) => {
                providers.insert(
                    decl.name.clone(),
                    Provider {
                        name: decl.name.clone(),
                        program,
                        args: command.cloned().collect(),
                        env_pass: decl.env_pass.clone(),
                        timeout_ms: decl.timeout_ms,
                        secret_ops: decl.secret_ops.clone(),
                        ops: decl.ops.clone(),
                    },
                );
            }
            Err(why) => problems.push(format!("provider `{}`: {why}", decl.name)),
        }
    }
    let mut declared_sources = BTreeMap::new();
    for decl in sources {
        let mut command = decl.command.iter();
        let Some(first) = command.next() else {
            problems.push(format!(
                "secret source `{}` declares an empty command",
                decl.name
            ));
            continue;
        };
        let rest: Vec<String> = command.cloned().collect();
        let places = rest
            .iter()
            .filter(|word| word.as_str() == PLACEHOLDER)
            .count();
        if decl.name == RESERVED[0] || decl.name == RESERVED[1] {
            problems.push(format!(
                "secret source `{}` takes the name of a built-in source; a reference of that \
                 name never reaches it",
                decl.name
            ));
            continue;
        }
        if places != 1 {
            problems.push(format!(
                "secret source `{}` names the `{PLACEHOLDER}` word {places} times; exactly one \
                 word receives the key a `secret` reference names",
                decl.name
            ));
            continue;
        }
        if declared_sources.contains_key(&decl.name) {
            // A name names one program: a second declaration of it
            // would quietly take the first one's place.
            problems.push(format!(
                "secret source `{}` is declared twice; a name names one program",
                decl.name
            ));
            continue;
        }
        match program_of(&root_real, &dir, first) {
            Ok(program) => {
                declared_sources.insert(
                    decl.name.clone(),
                    SecretSource {
                        name: decl.name.clone(),
                        program,
                        args: rest,
                        env_pass: decl.env_pass.clone(),
                        timeout_ms: decl.timeout_ms,
                    },
                );
            }
            Err(why) => problems.push(format!("secret source `{}`: {why}", decl.name)),
        }
    }
    if problems.is_empty() {
        Ok(Manifest {
            providers,
            sources: declared_sources,
            path: source.path().to_path_buf(),
        })
    } else {
        Err(problems)
    }
}

/// One command's first word: a name held beside the manifest resolves
/// there; another slash-free word resolves on `PATH`; a slashed path
/// resolves against the manifest's directory, inside the root. An
/// absolute path is refused.
fn program_of(root_real: &Path, dir: &Path, spelled: &str) -> Result<PathBuf, String> {
    let word = Path::new(spelled);
    if word.is_absolute() {
        return Err(format!(
            "`{spelled}` is an absolute path; a command starts with a path relative to the \
             manifest or a bare interpreter name, so the manifest stays relocatable"
        ));
    }
    if !spelled.contains('/') {
        let beside = dir.join(word);
        if beside.is_file() {
            if !executable(&beside) {
                return Err(format!(
                    "`{spelled}` is {} beside the manifest, which is not executable",
                    beside.display()
                ));
            }
            return contained(root_real, &beside);
        }
        let path =
            std::env::var_os("PATH").unwrap_or_else(|| std::ffi::OsString::from("/usr/bin:/bin"));
        for entry in std::env::split_paths(&path) {
            let candidate = entry.join(word);
            if candidate.is_file() && executable(&candidate) {
                return candidate.canonicalize().map_err(|error| {
                    format!("`{spelled}` on PATH at {}: {error}", candidate.display())
                });
            }
        }
        return Err(format!(
            "`{spelled}` names no file beside the manifest and no `PATH` entry holds it"
        ));
    }
    let joined = dir.join(word);
    if !joined.is_file() {
        return Err(format!(
            "`{spelled}` resolves to {}, which names no file",
            joined.display()
        ));
    }
    if !executable(&joined) {
        return Err(format!(
            "`{spelled}` resolves to {}, which is not executable",
            joined.display()
        ));
    }
    contained(root_real, &joined)
}

/// The realpath of `joined`, proven inside the document root.
fn contained(root_real: &Path, joined: &Path) -> Result<PathBuf, String> {
    let real = joined.canonicalize().map_err(|error| {
        format!(
            "`{}` resolves to {} but names no file: {error}",
            joined.display(),
            joined.display()
        )
    })?;
    if !real.starts_with(root_real) {
        return Err(format!(
            "the command resolves to {}, outside the document root {}",
            real.display(),
            root_real.display()
        ));
    }
    Ok(real)
}

/// Whether the path's owner may execute it.
fn executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .map(|meta| meta.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}
