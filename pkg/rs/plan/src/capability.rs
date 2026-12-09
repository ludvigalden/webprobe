//! The closed capability vocabulary and a backend's declaration of
//! support: declared, never probed, light never derived.

/// Declares every capability once: its variant and its spelling.
macro_rules! capabilities {
    ($($variant:ident => $spelling:literal,)+) => {
        /// One capability a browser class may provide. Spellings are stable.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[non_exhaustive]
        pub enum Capability {
            $($variant,)+
        }

        impl Capability {
            /// Every capability, in table order.
            pub const ALL: &'static [Capability] = &[$(Capability::$variant,)+];

            /// The capability as printed.
            pub fn spelling(self) -> &'static str {
                match self {
                    $(Capability::$variant => $spelling,)+
                }
            }
        }
    };
}

capabilities! {
    Dom => "dom",
    Js => "js",
    ConsoleEvents => "console-events",
    NetworkEvents => "network-events",
    NetworkCounters => "network-counters",
    FetchRouting => "fetch-routing",
    CookieJar => "cookie-jar",
    InputElement => "input-element",
    Keyboard => "keyboard",
    EmulationViewport => "emulation-viewport",
    EmulationEnvironment => "emulation-environment",
    EmulationTimezone => "emulation-timezone",
    CertIgnore => "cert-ignore",
    SwBlock => "sw-block",
    SwRegister => "sw-register",
    Downloads => "downloads",
    SourceBody => "source-body",
    ShadowSerialize => "shadow-serialize",
    AxTree => "ax-tree",
    CspEvents => "csp-events",
    Layout => "layout",
    Paint => "paint",
    MediaEmulation => "media-emulation",
    Animations => "animations",
    HoverElement => "hover-element",
    PointerCoordinate => "pointer-coordinate",
    ScrollCoordinate => "scroll-coordinate",
    MultiPageContext => "multi-page-context",
    MultiBrowserContext => "multi-browser-context",
    PersistentProfile => "persistent-profile",
    Extensions => "extensions",
    ClientCert => "client-cert",
    EvalScript => "eval-script",
    TextZoom => "text-zoom",
    Popups => "popups",
    Identity => "identity",
    Proxy => "proxy",
}

const COUNT: usize = Capability::ALL.len();

const _: () = assert!(COUNT <= 64, "a capability set is one u64");

impl Capability {
    const fn bit(self) -> u64 {
        1 << self as u32
    }
}

/// A set of capabilities.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Capabilities(u64);

impl Capabilities {
    pub const EMPTY: Capabilities = Capabilities(0);

    pub const fn of(list: &[Capability]) -> Capabilities {
        let mut bits = 0;
        let mut i = 0;
        while i < list.len() {
            bits |= list[i].bit();
            i += 1;
        }
        Capabilities(bits)
    }

    pub const fn with(self, capability: Capability) -> Capabilities {
        Capabilities(self.0 | capability.bit())
    }

    pub const fn has(self, capability: Capability) -> bool {
        self.0 & capability.bit() != 0
    }

    pub const fn union(self, other: Capabilities) -> Capabilities {
        Capabilities(self.0 | other.0)
    }

    pub const fn minus(self, other: Capabilities) -> Capabilities {
        Capabilities(self.0 & !other.0)
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// The members, in table order.
    pub fn iter(self) -> impl Iterator<Item = Capability> {
        Capability::ALL
            .iter()
            .copied()
            .filter(move |capability| self.has(*capability))
    }
}

/// How a backend supports one capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Support {
    Yes,
    /// Present, but awaiting a recorded verification; refused until then.
    Pending,
    No,
}

/// A backend's support for every capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Declaration {
    support: [Support; COUNT],
}

/// Build a declaration that names every capability exactly once; in a
/// `const`, a missing or repeated capability fails the build.
pub const fn declare(table: &[(Capability, Support)]) -> Declaration {
    let mut support = [Support::No; COUNT];
    let mut named = [false; COUNT];
    let mut i = 0;
    while i < table.len() {
        let index = table[i].0 as usize;
        assert!(
            !named[index],
            "a capability declaration must name every capability exactly once"
        );
        named[index] = true;
        support[index] = table[i].1;
        i += 1;
    }
    let mut j = 0;
    while j < COUNT {
        assert!(
            named[j],
            "a capability declaration must name every capability exactly once"
        );
        j += 1;
    }
    Declaration { support }
}

impl Declaration {
    pub const fn support(&self, capability: Capability) -> Support {
        self.support[capability as usize]
    }

    /// Whether every capability is supported outright.
    pub const fn all_yes(&self) -> bool {
        let mut i = 0;
        while i < COUNT {
            if !matches!(self.support[i], Support::Yes) {
                return false;
            }
            i += 1;
        }
        true
    }

    /// Of `needs`, the capabilities declared `No` and those declared
    /// `Pending`.
    pub fn missing(&self, needs: Capabilities) -> (Capabilities, Capabilities) {
        let mut no = Capabilities::EMPTY;
        let mut pending = Capabilities::EMPTY;
        for capability in needs.iter() {
            match self.support(capability) {
                Support::Yes => {}
                Support::Pending => pending = pending.with(capability),
                Support::No => no = no.with(capability),
            }
        }
        (no, pending)
    }
}
