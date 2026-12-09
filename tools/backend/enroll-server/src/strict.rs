// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! JSON objects read as objects only. A struct that derives
//! Deserialize also reads an array of its fields in their order, so
//! `["shirudo.tree.query/1", "000b..."]` would pass for a query. No
//! message or file of the services is written that way, and a
//! parser that refuses what it does not know refuses that too. A map
//! is read with `unique_map`, which refuses a key given twice.

use std::collections::BTreeMap;
use std::fmt;
use std::marker::PhantomData;

use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde::de::value::MapAccessDeserializer;
use serde::de::{Deserializer, MapAccess, Visitor};

/// Reads a key that may be left out but, when given, is not null:
/// `#[serde(default, deserialize_with = "strict::present")]`.
pub fn present<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(d).map(Some)
}

/// Reads a `T` from an object. For a member that is a struct:
/// `#[serde(deserialize_with = "strict::object")]`.
pub fn object<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct Object<T>(PhantomData<T>);

    impl<'de, T: Deserialize<'de>> Visitor<'de> for Object<T> {
        type Value = T;

        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("an object")
        }

        fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
            T::deserialize(MapAccessDeserializer::new(map))
        }
    }

    d.deserialize_map(Object(PhantomData))
}

/// A `T` that is read from an object, for the elements of a list.
#[derive(Debug, PartialEq)]
pub struct Strict<T>(pub T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Strict<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Strict<T>, D::Error> {
        object(d).map(Strict)
    }
}

/// Reads a whole document, which is one object and nothing after it.
pub fn from_slice<'a, T: Deserialize<'a>>(bytes: &'a [u8]) -> serde_json::Result<T> {
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let value = object(&mut de)?;
    de.end()?;
    Ok(value)
}

/// Reads a policy file's bytes, at most `max` of them, as an object
/// and checks the policy with `check`.
pub fn parse_policy<T: DeserializeOwned>(
    bytes: &[u8],
    max: usize,
    check: impl FnOnce(&T) -> Result<(), String>,
) -> Result<T, String> {
    if bytes.len() > max {
        return Err(format!("larger than {max} bytes"));
    }
    let policy: T = from_slice(bytes).map_err(|e| e.to_string())?;
    check(&policy)?;
    Ok(policy)
}

/// A JSON object read as a map, refusing a key given twice. serde's own
/// map would keep the last one in silence.
pub fn unique_map<'de, D, V>(d: D) -> Result<BTreeMap<String, V>, D::Error>
where
    D: Deserializer<'de>,
    V: Deserialize<'de>,
{
    struct Unique<V>(PhantomData<V>);

    impl<'de, V: Deserialize<'de>> Visitor<'de> for Unique<V> {
        type Value = BTreeMap<String, V>;

        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("an object")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut out = BTreeMap::new();
            while let Some((key, value)) = map.next_entry::<String, V>()? {
                if out.contains_key(&key) {
                    return Err(serde::de::Error::custom(format!(
                        "the key {key:?} is given twice"
                    )));
                }
                out.insert(key, value);
            }
            Ok(out)
        }
    }

    d.deserialize_map(Unique(PhantomData))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Deserialize, PartialEq)]
    #[serde(deny_unknown_fields)]
    struct Inner {
        n: u32,
    }

    #[derive(Debug, Deserialize, PartialEq)]
    #[serde(deny_unknown_fields)]
    struct Outer {
        name: String,
        #[serde(deserialize_with = "object")]
        inner: Inner,
        #[serde(default)]
        list: Vec<Strict<Inner>>,
    }

    fn read(doc: &str) -> serde_json::Result<Outer> {
        from_slice(doc.as_bytes())
    }

    #[test]
    fn an_object_is_read() {
        let outer = read(r#" {"name": "a", "inner": {"n": 1}, "list": [{"n": 2}]} "#).unwrap();
        assert_eq!((outer.name.as_str(), outer.inner.n), ("a", 1));
        assert_eq!(outer.list[0].0, Inner { n: 2 });
    }

    #[test]
    fn an_array_of_the_fields_is_not() {
        // What the derive alone would take.
        assert!(serde_json::from_str::<Inner>("[1]").is_ok());
        for bad in [
            r#"["a", {"n": 1}]"#,
            r#"{"name": "a", "inner": [1]}"#,
            r#"{"name": "a", "inner": {"n": 1}, "list": [[2]]}"#,
            r#""a""#,
            "null",
            "7",
        ] {
            assert!(read(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_checks_of_the_struct_still_hold() {
        for bad in [
            r#"{"name": "a", "inner": {"n": 1, "m": 2}}"#,
            r#"{"name": "a", "inner": {"n": 1, "n": 2}}"#,
            r#"{"name": "a", "name": "b", "inner": {"n": 1}}"#,
            r#"{"name": "a"}"#,
            r#"{"name": "a", "inner": {"n": 1}} x"#,
            r#"{"name": "a", "inner": {"n": 1}}{}"#,
            "",
        ] {
            assert!(read(bad).is_err(), "{bad}");
        }
    }
}
