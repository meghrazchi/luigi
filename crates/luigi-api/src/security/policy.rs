//! The check of a page's own Content-Security-Policy from the UI's `csp-manifest.json`
//! (ADR-0064, ADR-0065).
//!
//! `build.rs` includes this file and fails the build on an unsafe manifest entry; the server runs
//! the same check again before it sends a page's policy, and sends the fixed policy otherwise.
//! A page policy may never be looser than the fixed policy, except for the inline scripts and
//! style attributes it allows by hash:
//!
//! - `frame-ancestors`, `base-uri` and `object-src` are `'none'`;
//! - `script-src` is `'self'` and SHA-256/384/512 hashes, never `'unsafe-inline'`,
//!   `'unsafe-eval'`, `'strict-dynamic'`, a scheme or a host;
//! - `style-src` is `'self'`, `'unsafe-hashes'` and hashes;
//! - every other directive is `'self'` or `'none'`;
//! - the directives that close what `default-src` does not cover are all present.

/// The directives every page policy names: `default-src`, `script-src` and those that do not
/// fall back to `default-src`, plus `object-src`, which must be stricter than it.
const REQUIRED_DIRECTIVES: [&str; 6] = [
    "default-src",
    "script-src",
    "object-src",
    "base-uri",
    "form-action",
    "frame-ancestors",
];

/// Whether `source` (in lower case) is a hash source such as `'sha256-…'`.
fn is_hash(source: &str) -> bool {
    ["'sha256-", "'sha384-", "'sha512-"]
        .iter()
        .find_map(|prefix| source.strip_prefix(prefix))
        .and_then(|rest| rest.strip_suffix('\''))
        .is_some_and(|digest| {
            !digest.is_empty()
                && digest
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='))
        })
}

/// Whether the directive `directive` may list `source` (both in lower case).
fn allows(directive: &str, source: &str) -> bool {
    match directive {
        "frame-ancestors" | "base-uri" | "object-src" => source == "'none'",
        "script-src" => source == "'self'" || is_hash(source),
        "style-src" => matches!(source, "'self'" | "'unsafe-hashes'") || is_hash(source),
        _ => matches!(source, "'self'" | "'none'"),
    }
}

/// What makes `policy` unsafe as a page's policy; none when it is safe.
#[must_use]
pub fn policy_problem(policy: &str) -> Option<String> {
    if !policy
        .bytes()
        .all(|byte| byte == b' ' || byte.is_ascii_graphic())
    {
        return Some("it has a character a header cannot carry".to_owned());
    }
    let mut named = Vec::new();
    for directive in policy.split(';') {
        let mut words = directive.split_ascii_whitespace();
        let Some(name) = words.next() else {
            continue;
        };
        let name = name.to_ascii_lowercase();
        if let Some(source) = words.find(|source| !allows(&name, &source.to_ascii_lowercase())) {
            return Some(format!(
                "`{name}` allows `{source}`, which a page policy may not"
            ));
        }
        named.push(name);
    }
    REQUIRED_DIRECTIVES
        .iter()
        .find(|required| !named.iter().any(|name| name == *required))
        .map(|missing| format!("it has no `{missing}` directive"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A policy like the ones `ui/scripts/write-csp.mjs` writes.
    const GENERATED: &str = "default-src 'none'; script-src 'self' \
         'sha256-Ab+/9=' 'sha256-Cd0='; style-src 'self' 'unsafe-hashes' 'sha256-Ef1='; \
         img-src 'self'; font-src 'self'; connect-src 'self'; manifest-src 'self'; \
         base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'";

    #[test]
    fn policy_problem_when_the_policy_is_generated_by_the_ui_build_finds_none() {
        assert_eq!(policy_problem(GENERATED), None);
        assert_eq!(policy_problem(&GENERATED.to_ascii_uppercase()), None);
        assert_eq!(policy_problem(&format!(";{GENERATED};; ")), None);
    }

    #[test]
    fn policy_problem_when_the_fixed_policy_is_checked_refuses_its_data_images() {
        // The fixed policy allows `data:` images; a page policy may not.
        assert_eq!(
            policy_problem(crate::security::CONTENT_SECURITY_POLICY_VALUE),
            Some("`img-src` allows `data:`, which a page policy may not".to_owned())
        );
    }

    #[test]
    fn policy_problem_when_a_source_is_looser_than_the_fixed_policy_names_it() {
        let cases = [
            (
                "script-src 'self'",
                "script-src 'self' 'unsafe-inline'",
                "'unsafe-inline'",
            ),
            (
                "script-src 'self'",
                "script-src 'self' 'unsafe-eval'",
                "'unsafe-eval'",
            ),
            ("script-src 'self'", "script-src *", "*"),
            (
                "script-src 'self'",
                "script-src 'strict-dynamic'",
                "'strict-dynamic'",
            ),
            ("script-src 'self'", "script-src https:", "https:"),
            ("script-src 'self'", "script-src 'sha256-'", "'sha256-'"),
            ("script-src 'self'", "script-src 'sha256-a b'", "'sha256-a"),
            ("script-src 'self'", "script-src 'sha256-a!'", "'sha256-a!'"),
            ("script-src 'self'", "script-src 'sha1-abc='", "'sha1-abc='"),
            ("script-src 'self'", "script-src 'sha256-abc", "'sha256-abc"),
            (
                "script-src 'self'",
                "script-src 'unsafe-hashes'",
                "'unsafe-hashes'",
            ),
            (
                "style-src 'self'",
                "style-src 'unsafe-inline'",
                "'unsafe-inline'",
            ),
            ("frame-ancestors 'none'", "frame-ancestors 'self'", "'self'"),
            ("base-uri 'none'", "base-uri 'self'", "'self'"),
            ("object-src 'none'", "object-src 'self'", "'self'"),
            (
                "connect-src 'self'",
                "connect-src http://evil.example",
                "http://evil.example",
            ),
            ("default-src 'none'", "default-src *", "*"),
        ];
        for (safe, loose, source) in cases {
            // Arrange
            let policy = GENERATED.replacen(safe, loose, 1);

            // Act
            let problem = policy_problem(&policy);

            // Assert
            let problem = problem.unwrap();
            assert!(problem.contains(&format!("`{source}`")), "{problem}");
        }
    }

    #[test]
    fn policy_problem_when_a_required_directive_is_missing_names_it() {
        for required in REQUIRED_DIRECTIVES {
            // Arrange
            let policy = GENERATED
                .split("; ")
                .filter(|directive| !directive.starts_with(required))
                .collect::<Vec<_>>()
                .join("; ");

            // Act / Assert
            assert_eq!(
                policy_problem(&policy),
                Some(format!("it has no `{required}` directive"))
            );
        }
    }

    #[test]
    fn policy_problem_when_the_policy_has_a_control_character_refuses_it() {
        assert_eq!(
            policy_problem(&format!("{GENERATED}\r\nx-injected: 1")),
            Some("it has a character a header cannot carry".to_owned())
        );
    }
}
