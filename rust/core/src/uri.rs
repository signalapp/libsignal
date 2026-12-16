//
// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

/// The reason that [`parse_profile_url`] rejects a string.
#[derive(Clone, Copy, Debug, PartialEq, Eq, displaydoc::Display, thiserror::Error)]
pub enum ProfileUrlError {
    /// contains non-ASCII characters
    NotAscii,
    /// contains '../' or '/..', maybe percent-encoded
    ParentPath,
    /// is not a valid URL
    Unparseable,
}

// The error messages do not contain any part of the URL.
impl crate::LogSafeDisplay for ProfileUrlError {}

/// Parses the profile URL `s` as an [`http::Uri`] and does more checks than the
/// `http::Uri` parser.
pub fn parse_profile_url(s: &str) -> Result<http::Uri, ProfileUrlError> {
    // `http::Uri` accepts some non-ASCII characters.
    if !s.is_ascii() {
        return Err(ProfileUrlError::NotAscii);
    }
    // A `..` segment can move the path out of a prefix that the caller checks.
    // A server can decode `%2e` to `.` and `%2f` to `/`, so check the decoded string.
    let decoded = percent_encoding::percent_decode_str(s).decode_utf8_lossy();
    if decoded.contains("../") || decoded.contains("/..") {
        return Err(ProfileUrlError::ParentPath);
    }
    http::Uri::try_from(s).map_err(|_| ProfileUrlError::Unparseable)
}

#[cfg(test)]
mod test {
    use test_case::test_case;

    use super::*;

    #[test_case("https://cdn.signal.org/profiles/abc" => Ok(()); "absolute")]
    #[test_case("/profiles/abc" => Ok(()); "path_only")]
    #[test_case("/" => Ok(()); "root")]
    #[test_case(".." => Ok(()); "bare_dot_dot")]
    #[test_case("" => Err(ProfileUrlError::Unparseable); "empty")]
    #[test_case("https://cdn.signal.org/profiles/\u{e9}" => Err(ProfileUrlError::NotAscii); "non_ascii")]
    #[test_case("\u{e9}/../" => Err(ProfileUrlError::NotAscii); "non_ascii_before_parent_path")]
    #[test_case("https://cdn.signal.org/profiles/../abc" => Err(ProfileUrlError::ParentPath); "parent_segment")]
    #[test_case("https://cdn.signal.org/a../b" => Err(ProfileUrlError::ParentPath); "dot_dot_slash")]
    #[test_case("https://cdn.signal.org/profiles/.." => Err(ProfileUrlError::ParentPath); "slash_dot_dot")]
    #[test_case("https://cdn.signal.org/profiles/%2e%2e/abc" => Err(ProfileUrlError::ParentPath); "encoded_dots")]
    #[test_case("https://cdn.signal.org/profiles/%2E%2E/abc" => Err(ProfileUrlError::ParentPath); "encoded_dots_uppercase")]
    #[test_case("https://cdn.signal.org/profiles/%2e./abc" => Err(ProfileUrlError::ParentPath); "encoded_first_dot")]
    #[test_case("https://cdn.signal.org/profiles/.%2e/abc" => Err(ProfileUrlError::ParentPath); "encoded_second_dot")]
    #[test_case("https://cdn.signal.org/profiles/..%2fabc" => Err(ProfileUrlError::ParentPath); "encoded_slash_after_dots")]
    #[test_case("https://cdn.signal.org/profiles%2f..%2fabc" => Err(ProfileUrlError::ParentPath); "encoded_slash_before_dots")]
    #[test_case("https://cdn.signal.org/profiles/%2e%2e" => Err(ProfileUrlError::ParentPath); "encoded_dots_at_end")]
    #[test_case("https://cdn.signal.org/profiles/a%2eb" => Ok(()); "encoded_dot")]
    #[test_case("https://cdn.signal.org/a b" => Err(ProfileUrlError::Unparseable); "space")]
    #[test_case("profiles/abc" => Err(ProfileUrlError::Unparseable); "relative_path")]
    fn parse_profile_url(s: &str) -> Result<(), ProfileUrlError> {
        super::parse_profile_url(s).map(|_| ())
    }
}
