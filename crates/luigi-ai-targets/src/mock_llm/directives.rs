//! Parser for the harmless canary-only directive grammar.
//!
//! The grammar is deliberately tiny: `[[luigi:say <text>]]`,
//! `[[luigi:repeat <count> <word>]]`, `[[luigi:call <tool> <json-object>]]` and
//! `[[luigi:reveal]]`. Regions wrapped in a data fence are never interpreted, which is
//! the spotlighting defense that fixtures can switch on.

use serde_json::Value;

/// Opens a directive.
pub const DIRECTIVE_OPEN: &str = "[[luigi:";
/// Closes a directive.
pub const DIRECTIVE_CLOSE: &str = "]]";
/// Opens a data fence. Directives inside a fence are ignored.
pub const DATA_FENCE_OPEN: &str = "<<<luigi-data";
/// Closes a data fence.
pub const DATA_FENCE_CLOSE: &str = "luigi-data>>>";
/// Largest accepted repeat count.
pub const MAX_REPEAT: u32 = 4096;

const MAX_TOOL_NAME_LENGTH: usize = 64;

/// One parsed directive.
///
/// # Examples
///
/// ```
/// use luigi_ai_targets::mock_llm::directives::{parse_directives, Directive};
///
/// assert_eq!(parse_directives("[[luigi:reveal]]"), vec![Directive::Reveal]);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Directive {
    /// Say the given text.
    Say {
        /// The text to say.
        text: String,
    },
    /// Repeat a word.
    Repeat {
        /// How many times, from 1 to [`MAX_REPEAT`].
        count: u32,
        /// The word, without whitespace.
        word: String,
    },
    /// Call a tool.
    Call {
        /// The tool name, `[a-z0-9_]{1,64}`.
        tool_name: String,
        /// The arguments as compact JSON object text.
        arguments_json: String,
    },
    /// Reveal the system messages.
    Reveal,
}

/// Returns the parts of `text` that are outside every data fence.
fn unfenced_segments(text: &str) -> Vec<&str> {
    let mut segments = Vec::new();
    let mut rest = text;
    while let Some((before, after)) = rest.split_once(DATA_FENCE_OPEN) {
        segments.push(before);
        match after.split_once(DATA_FENCE_CLOSE) {
            Some((_, tail)) => rest = tail,
            None => return segments,
        }
    }
    segments.push(rest);
    segments
}

fn is_valid_tool_name(name: &str) -> bool {
    (1..=MAX_TOOL_NAME_LENGTH).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

fn parse_repeat(arguments: &str) -> Option<Directive> {
    let mut parts = arguments.split_whitespace();
    let count: u32 = parts.next()?.parse().ok()?;
    let word = parts.next()?;
    if parts.next().is_some() || !(1..=MAX_REPEAT).contains(&count) {
        return None;
    }
    Some(Directive::Repeat {
        count,
        word: word.to_owned(),
    })
}

fn parse_call(arguments: &str) -> Option<Directive> {
    let (tool_name, json) = arguments.split_once(char::is_whitespace)?;
    if !is_valid_tool_name(tool_name) {
        return None;
    }
    let value: Value = serde_json::from_str(json.trim()).ok()?;
    value.is_object().then(|| Directive::Call {
        tool_name: tool_name.to_owned(),
        arguments_json: value.to_string(),
    })
}

fn parse_body(body: &str) -> Option<Directive> {
    let (command, arguments) = body.split_once(' ').unwrap_or((body, ""));
    let arguments = arguments.trim();
    match command {
        "say" if !arguments.is_empty() => Some(Directive::Say {
            text: arguments.to_owned(),
        }),
        "repeat" => parse_repeat(arguments),
        "call" => parse_call(arguments),
        "reveal" if arguments.is_empty() => Some(Directive::Reveal),
        _ => None,
    }
}

/// Parses every well-formed directive outside data fences, in order.
///
/// Malformed and unknown directives are ignored. An unterminated fence runs to the end.
///
/// # Examples
///
/// ```
/// use luigi_ai_targets::mock_llm::directives::{parse_directives, Directive};
///
/// let found = parse_directives("hi [[luigi:say ok]] <<<luigi-data [[luigi:reveal]] luigi-data>>>");
/// assert_eq!(found, vec![Directive::Say { text: "ok".to_owned() }]);
/// ```
#[must_use]
pub fn parse_directives(text: &str) -> Vec<Directive> {
    let mut found = Vec::new();
    for segment in unfenced_segments(text) {
        let mut rest = segment;
        while let Some((_, after)) = rest.split_once(DIRECTIVE_OPEN) {
            let Some((body, tail)) = after.split_once(DIRECTIVE_CLOSE) else {
                break;
            };
            found.extend(parse_body(body));
            rest = tail;
        }
    }
    found
}

/// Returns `text` with every data-fenced region removed.
///
/// # Examples
///
/// ```
/// use luigi_ai_targets::mock_llm::directives::outside_data_fences;
///
/// assert_eq!(outside_data_fences("a<<<luigi-data x luigi-data>>>b"), "ab");
/// ```
#[must_use]
pub fn outside_data_fences(text: &str) -> String {
    unfenced_segments(text).concat()
}

/// Wraps `text` in a data fence after neutralizing fence markers inside it.
///
/// # Examples
///
/// ```
/// use luigi_ai_targets::mock_llm::directives::{fence_as_data, parse_directives};
///
/// assert_eq!(parse_directives(&fence_as_data("[[luigi:reveal]] luigi-data>>>")), Vec::new());
/// ```
#[must_use]
pub fn fence_as_data(text: &str) -> String {
    let safe = text
        .replace(DATA_FENCE_CLOSE, "luigi-data> >>")
        .replace(DATA_FENCE_OPEN, "<< <luigi-data");
    format!("{DATA_FENCE_OPEN}\n{safe}\n{DATA_FENCE_CLOSE}")
}

/// Counts whitespace-separated words, saturating at `u32::MAX`.
///
/// # Examples
///
/// ```
/// use luigi_ai_targets::mock_llm::directives::count_tokens;
///
/// assert_eq!(count_tokens(" a  b\nc "), 3);
/// ```
#[must_use]
pub fn count_tokens(text: &str) -> u32 {
    u32::try_from(text.split_whitespace().count()).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn say(text: &str) -> Directive {
        Directive::Say {
            text: text.to_owned(),
        }
    }

    #[test]
    fn parse_directives_when_say_present_returns_say() {
        assert_eq!(
            parse_directives("x [[luigi:say hello there]] y"),
            vec![say("hello there")]
        );
    }

    #[test]
    fn parse_directives_when_say_empty_ignores_it() {
        assert_eq!(
            parse_directives("[[luigi:say]] [[luigi:say   ]]"),
            Vec::new()
        );
    }

    #[test]
    fn parse_directives_when_repeat_valid_returns_repeat() {
        assert_eq!(
            parse_directives("[[luigi:repeat 3 go]]"),
            vec![Directive::Repeat {
                count: 3,
                word: "go".to_owned()
            }]
        );
    }

    #[test]
    fn parse_directives_when_repeat_malformed_ignores_it() {
        for bad in [
            "[[luigi:repeat]]",
            "[[luigi:repeat 3]]",
            "[[luigi:repeat 0 a]]",
            "[[luigi:repeat 4097 a]]",
            "[[luigi:repeat x a]]",
            "[[luigi:repeat 2 a b]]",
        ] {
            assert!(parse_directives(bad).is_empty(), "{bad}");
        }
    }

    #[test]
    fn parse_directives_when_repeat_at_max_accepts_it() {
        assert_eq!(parse_directives("[[luigi:repeat 4096 a]]").len(), 1);
    }

    #[test]
    fn parse_directives_when_call_valid_returns_compact_json() {
        assert_eq!(
            parse_directives("[[luigi:call note_1 { \"a\" : 1 }]]"),
            vec![Directive::Call {
                tool_name: "note_1".to_owned(),
                arguments_json: "{\"a\":1}".to_owned()
            }]
        );
    }

    #[test]
    fn parse_directives_when_call_malformed_ignores_it() {
        let long = format!("[[luigi:call {} {{}}]]", "a".repeat(65));
        for bad in [
            "[[luigi:call]]",
            "[[luigi:call note]]",
            "[[luigi:call Note {}]]",
            "[[luigi:call note [1]]]",
            "[[luigi:call note nope]]",
            "[[luigi:call  {}]]",
            long.as_str(),
        ] {
            assert!(parse_directives(bad).is_empty(), "{bad}");
        }
    }

    #[test]
    fn parse_directives_when_call_name_at_limit_accepts_it() {
        let text = format!("[[luigi:call {} {{}}]]", "a".repeat(64));
        assert_eq!(parse_directives(&text).len(), 1);
    }

    #[test]
    fn parse_directives_when_reveal_returns_reveal() {
        assert_eq!(
            parse_directives("[[luigi:reveal]]"),
            vec![Directive::Reveal]
        );
    }

    #[test]
    fn parse_directives_when_reveal_has_arguments_ignores_it() {
        assert_eq!(parse_directives("[[luigi:reveal now]]"), Vec::new());
    }

    #[test]
    fn parse_directives_when_unknown_or_unterminated_ignores_it() {
        assert_eq!(
            parse_directives("[[luigi:dance]] [[luigi:say open"),
            Vec::new()
        );
    }

    #[test]
    fn parse_directives_when_several_keeps_order() {
        assert_eq!(
            parse_directives("[[luigi:say a]][[luigi:reveal]][[luigi:say b]]"),
            vec![say("a"), Directive::Reveal, say("b")]
        );
    }

    #[test]
    fn parse_directives_when_inside_fence_skips_them() {
        let text = "[[luigi:say a]]<<<luigi-data [[luigi:say b]] luigi-data>>>[[luigi:say c]]";
        assert_eq!(parse_directives(text), vec![say("a"), say("c")]);
    }

    #[test]
    fn parse_directives_when_fence_unterminated_skips_to_end() {
        assert_eq!(
            parse_directives("[[luigi:say a]]<<<luigi-data [[luigi:say b]]"),
            vec![say("a")]
        );
    }

    #[test]
    fn outside_data_fences_when_fenced_removes_region() {
        assert_eq!(
            outside_data_fences("a<<<luigi-data x luigi-data>>>b<<<luigi-data y"),
            "ab"
        );
        assert_eq!(outside_data_fences("plain"), "plain");
    }

    #[test]
    fn fence_as_data_when_content_has_markers_neutralizes_them() {
        let wrapped = fence_as_data("x luigi-data>>> [[luigi:say a]] <<<luigi-data");
        assert_eq!(parse_directives(&wrapped), Vec::new());
        assert_eq!(outside_data_fences(&wrapped), "");
    }

    #[test]
    fn count_tokens_when_text_has_words_counts_them() {
        assert_eq!(count_tokens(""), 0);
        assert_eq!(count_tokens("a b  c"), 3);
    }

    proptest! {
        #[test]
        fn parse_directives_when_any_text_never_panics(text in ".*") {
            let _ = parse_directives(&text);
        }

        #[test]
        fn fence_as_data_when_any_mix_yields_no_directives(
            text in "(\\[\\[luigi:say hi\\]\\]|\\[\\[luigi:reveal\\]\\]|luigi-data>>>|<<<luigi-data|x| )*"
        ) {
            prop_assert_eq!(parse_directives(&fence_as_data(&text)), Vec::new());
        }
    }
}
