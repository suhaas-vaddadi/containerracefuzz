//! Run config, schedule format, replay policy, finding identity, partial order
//! and dedup.

mod finding;
mod format;
mod order;
mod replay;

pub use finding::{normalize, Class, Dedup, Finding};
pub use format::{esc, Config, Schedule};
pub use order::{canonical, canonical_indices};
pub use replay::{tolerated, Divergence, Fixed, Step};

/// `Display` and `FromStr` for a unit enum, by the given names.
#[macro_export]
macro_rules! names {
    ($t:ident { $($v:ident = $s:literal),* $(,)? }) => {
        impl std::fmt::Display for $t {
            fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str(match self { $($t::$v => $s),* })
            }
        }
        impl std::str::FromStr for $t {
            type Err = ::anyhow::Error;
            fn from_str(s: &str) -> ::anyhow::Result<Self> {
                Ok(match s {
                    $($s => $t::$v,)*
                    _ => ::anyhow::bail!("not a {}: {s:?}", stringify!($t)),
                })
            }
        }
    };
}
