//! Keep the guest transfer boundary testable without a VM or a guest filesystem.
use std::path::Path;

pub(super) fn basename(name: &str) -> Option<&Path> {
    (!name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)))
    .then(|| Path::new(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepted_names_always_resolve_to_one_visible_component() {
        for name in [
            "",
            ".",
            "..",
            ".hidden",
            "/root",
            "a/b",
            "a\\b",
            "Δ",
            &"x".repeat(129),
        ] {
            assert_eq!(basename(name), None, "{name:?}");
        }
        assert!(basename(&"x".repeat(128)).is_some());
        for byte in 0..=127_u8 {
            let c = char::from(byte);
            for name in [format!("{c}a"), format!("a{c}b"), format!("a{c}")] {
                let allowed = c.is_ascii_alphanumeric()
                    || "-_".contains(c)
                    || (c == '.' && !name.starts_with('.'));
                let result = basename(&name);
                assert_eq!(result.is_some(), allowed, "{name:?}");
                if let Some(path) = result {
                    assert_eq!(path.file_name().unwrap(), name.as_str());
                    assert_eq!(
                        Path::new("/work").join(path).parent(),
                        Some(Path::new("/work"))
                    );
                }
            }
        }
    }
}
