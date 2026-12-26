//! Names that a file system may take for the same one.
//!
//! "é" can be one character, or an "e" with an accent. Apple's file systems open
//! the same file for both, and some return another form than they were given.
//! Everywhere else these are two names.

use std::borrow::Cow;

/// The form that other systems use for a name. Only Apple's need this. Elsewhere
/// it is always the name itself.
pub fn composed(name: &str) -> Cow<'_, str> {
    #[cfg(target_vendor = "apple")]
    if !name.is_ascii()
        && !name.chars().all(is_whole)
        && let Some(composed) = super::apple::compose(name)
        && composed != name
    {
        return Cow::Owned(composed);
    }
    Cow::Borrowed(name)
}

/// The composed form of a name, or the decomposed one of a name that is composed.
/// `None` if it has only one.
pub fn other_form(name: &str) -> Option<String> {
    if let Cow::Owned(composed) = composed(name) {
        return Some(composed);
    }
    #[cfg(target_vendor = "apple")]
    if !name.is_ascii() {
        return super::apple::decompose(name).filter(|other| other != name);
    }
    None
}

/// Letters that never combine with the one before and have no other form. To ask
/// the system about all others would take a scan much time.
#[cfg(target_vendor = "apple")]
fn is_whole(letter: char) -> bool {
    matches!(letter,
        '\0'..='\u{2ff}'
        | '\u{400}'..='\u{482}'
        | '\u{48a}'..='\u{52f}'
        | '\u{3041}'..='\u{3096}'
        | '\u{30a0}'..='\u{30ff}'
        | '\u{4e00}'..='\u{9fff}'
        | '\u{ac00}'..='\u{d7a3}')
}

/// Whether both stand for the same file here. Case makes a difference.
pub fn same(one: &str, other: &str) -> bool {
    one == other || composed(one) == composed(other)
}

/// Names with the same result may be the same file on a system that ignores
/// case. Each file system has its own rules, so this is only a good guess.
pub fn folded(name: &str) -> String {
    composed(name).to_lowercase()
}

/// Whether a path in a synced folder is this folder, or lies in it.
pub fn inside(path: &str, folder: &str) -> bool {
    let rest = path.strip_prefix(folder);
    rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accents_have_two_forms_on_apple_systems_only() {
        let (one, two) = ("Fotos \u{fc}/\u{1ebf}", "Fotos u\u{308}/e\u{302}\u{301}");
        let apple = cfg!(target_vendor = "apple");
        assert_eq!(composed(two) == one, apple);
        assert_eq!(same(one, two), apple);
        assert_eq!(folded("FOTOS U\u{308}") == folded("fotos \u{fc}"), apple);
        for name in ["plain", "\u{fc}", "\u{65e5}\u{672c}", "a\u{feff}b"] {
            assert_eq!(composed(name), name);
        }
        assert!(!same("a\u{feff}b", "ab") && !same("a", "A") && !same("\u{fc}", "u"));
        assert_eq!(folded("Docs/A.TXT"), "docs/a.txt");
    }

    #[cfg(target_vendor = "apple")]
    #[test]
    fn no_whole_letter_has_another_form() {
        for letter in ('\0'..=char::MAX).filter(|letter| is_whole(*letter)) {
            // Together with one before and after that could combine.
            let text = format!("e{letter}e");
            let form = super::super::apple::compose(&text);
            assert_eq!(form.as_deref(), Some(&*text), "{:x}", letter as u32);
        }
    }

    #[test]
    fn a_folder_contains_only_what_is_below_it() {
        assert!(inside("a/b/c", "a/b") && inside("a/b", "a/b"));
        assert!(!inside("a/bc", "a/b") && !inside("a", "a/b"));
    }
}
