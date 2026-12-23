//
// Copyright (C) 2024 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

use rand::Rng;
use rand::distr::{Alphanumeric, SampleString as _};

/// Replaces the contents with something random that is the same length.
///
/// More specific than "scramble" or "accept(scrambler)", so it's clearer that this is the right
/// choice for how to scramble a particular field.
pub trait Randomize {
    fn randomize(&mut self, rng: &mut impl Rng);
}

impl<T> Randomize for Option<T>
where
    T: Randomize,
{
    fn randomize(&mut self, rng: &mut impl Rng) {
        if let Some(x) = self.as_mut() {
            x.randomize(rng)
        }
    }
}

impl Randomize for String {
    fn randomize(&mut self, rng: &mut impl Rng) {
        *self = Alphanumeric.sample_string(rng, self.len());
    }
}

impl Randomize for [u8] {
    fn randomize(&mut self, rng: &mut impl Rng) {
        rng.fill_bytes(self);
    }
}

impl Randomize for Vec<u8> {
    fn randomize(&mut self, rng: &mut impl Rng) {
        self.as_mut_slice().randomize(rng);
    }
}

impl<T: Randomize> Randomize for Vec<T> {
    fn randomize(&mut self, rng: &mut impl Rng) {
        self.iter_mut().for_each(|x| x.randomize(rng));
    }
}

macro_rules! randomize_integer {
    ($name:ty) => {
        impl Randomize for $name {
            fn randomize(&mut self, rng: &mut impl Rng) {
                *self = rng.random();
            }
        }
    };
}

randomize_integer!(u32);
randomize_integer!(u64);

/// Generates a random but valid v4 UUID.
pub fn random_uuid(rng: &mut impl Rng) -> Vec<u8> {
    uuid::Builder::from_random_bytes(rng.random())
        .into_uuid()
        .into_bytes()
        .to_vec()
}

/// Replaces each part of `url` between `/` characters with random letters and digits.
/// Each new part has the same length in bytes.
///
/// An `http://` or `https://` scheme does not change.
pub fn randomize_url(url: &mut String, rng: &mut impl Rng) {
    let scheme = ["https://", "http://"]
        .into_iter()
        .find(|scheme| url.starts_with(scheme))
        .unwrap_or_default();
    let rest: String = url[scheme.len()..]
        .bytes()
        .map(|b| {
            if b == b'/' {
                '/'
            } else {
                char::from(rng.sample(Alphanumeric))
            }
        })
        .collect();
    *url = format!("{scheme}{rest}");
}

#[cfg(test)]
mod test {
    use rand::SeedableRng as _;
    use test_case::test_case;

    #[test_case("" => ""; "empty")]
    #[test_case("https://cdn.signal.org/profiles/abc" => "https://zujxzBql3QHxEN/yynvh2SI/CH9"; "https")]
    #[test_case("http://cdn.signal.org/profiles/abc" => "http://zujxzBql3QHxEN/yynvh2SI/CH9"; "http")]
    #[test_case("profiles/abc" => "zujxzBql/3QH"; "relative_path")]
    #[test_case("/profiles/" => "/zujxzBql/"; "leading_and_trailing_slash")]
    #[test_case("https://cdn.signal.org//abc" => "https://zujxzBql3QHxEN//yyn"; "empty_part")]
    #[test_case("ftp://cdn.signal.org/abc" => "zujx//zBql3QHxENyynv/h2S"; "other_scheme")]
    #[test_case("https://cdn.signal.org/\u{e9}" => "https://zujxzBql3QHxEN/yy"; "non_ascii")]
    fn randomize_url(url: &str) -> String {
        let mut url = url.to_owned();
        super::randomize_url(&mut url, &mut rand::rngs::StdRng::seed_from_u64(0));
        url
    }
}
