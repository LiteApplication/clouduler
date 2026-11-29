//! Shared `serde(default = ..)` and `skip_serializing_if` predicates for bool
//! fields, so every config type spells them the same way.

pub fn default_true() -> bool {
    true
}

pub fn is_true(b: &bool) -> bool {
    *b
}

pub fn is_false(b: &bool) -> bool {
    !*b
}
