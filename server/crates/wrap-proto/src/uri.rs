//! WRAP URIs (`docs/PROTOCOL.md` 5.3): `wrap://host/<name>`, `wrap://agent/<name>`,
//! `wrap://relay/<name>` with `<name>` matching `^[A-Za-z0-9._-]{1,64}$`.
//!
//! URIs are compared as exact, case-sensitive strings; no DNS identity is used anywhere.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Scheme prefix of every WRAP URI (5.3).
pub const SCHEME: &str = "wrap://";
/// Maximum length of `<name>` (5.3).
pub const MAX_NAME_LEN: usize = 64;

/// The class of a WRAP principal (5.3): the second component of the URI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Class {
    /// `wrap://host/<name>`: a `wrapd` host (5.2).
    Host,
    /// `wrap://agent/<name>`: an agent, the client principal (5.2).
    Agent,
    /// `wrap://relay/<name>`: a `wrap-relay` (5.2, 14.1).
    Relay,
}

impl Class {
    /// The lowercase wire form: `host`, `agent` or `relay` (5.3).
    pub fn as_str(self) -> &'static str {
        match self {
            Class::Host => "host",
            Class::Agent => "agent",
            Class::Relay => "relay",
        }
    }
}

impl fmt::Display for Class {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Class {
    type Err = UriError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "host" => Ok(Class::Host),
            "agent" => Ok(Class::Agent),
            "relay" => Ok(Class::Relay),
            _ => Err(UriError::Class),
        }
    }
}

/// Why a string is not a WRAP URI (5.3).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UriError {
    /// The string does not start with `wrap://`.
    #[error("WRAP URI must start with wrap://")]
    Scheme,
    /// The class is not `host`, `agent` or `relay`.
    #[error("WRAP URI class must be host, agent or relay")]
    Class,
    /// The name is empty, longer than 64 characters or contains a character outside `[A-Za-z0-9._-]`.
    #[error("WRAP URI name must match ^[A-Za-z0-9._-]{{1,64}}$")]
    Name,
}

/// A parsed WRAP URI (5.3): `wrap://<class>/<name>`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct WrapUri {
    /// The principal class.
    pub class: Class,
    /// The name, matching `^[A-Za-z0-9._-]{1,64}$`.
    pub name: String,
}

impl WrapUri {
    /// Builds a URI from its parts, validating the name against 5.3.
    pub fn new(class: Class, name: impl Into<String>) -> Result<Self, UriError> {
        let name = name.into();
        if !is_valid_name(&name) {
            return Err(UriError::Name);
        }
        Ok(WrapUri { class, name })
    }
}

/// Whether `name` matches `^[A-Za-z0-9._-]{1,64}$` (5.3).
pub fn is_valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

impl fmt::Display for WrapUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{SCHEME}{}/{}", self.class, self.name)
    }
}

impl FromStr for WrapUri {
    type Err = UriError;

    /// Parses `^wrap://(host|agent|relay)/[A-Za-z0-9._-]{1,64}$` (5.3), case-sensitively.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let rest = s.strip_prefix(SCHEME).ok_or(UriError::Scheme)?;
        let (class, name) = rest.split_once('/').ok_or(UriError::Class)?;
        let class: Class = class.parse()?;
        WrapUri::new(class, name)
    }
}

impl Serialize for WrapUri {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for WrapUri {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_formats_every_class() {
        for (text, class) in [
            ("wrap://host/build-07", Class::Host),
            ("wrap://agent/ci-07", Class::Agent),
            ("wrap://relay/edge-01", Class::Relay),
        ] {
            let uri: WrapUri = text.parse().unwrap();
            assert_eq!(uri.class, class);
            assert_eq!(uri.to_string(), text);
        }
    }

    #[test]
    fn rejects_malformed() {
        assert_eq!("wrap://host/".parse::<WrapUri>(), Err(UriError::Name));
        assert_eq!("wrap://host".parse::<WrapUri>(), Err(UriError::Class));
        assert_eq!("wrap://user/x".parse::<WrapUri>(), Err(UriError::Class));
        assert_eq!("WRAP://host/x".parse::<WrapUri>(), Err(UriError::Scheme));
        assert_eq!("wrap://Host/x".parse::<WrapUri>(), Err(UriError::Class));
        assert_eq!("wrap://host/a b".parse::<WrapUri>(), Err(UriError::Name));
        assert_eq!("wrap://host/a/b".parse::<WrapUri>(), Err(UriError::Name));
        assert_eq!("wrap://host/é".parse::<WrapUri>(), Err(UriError::Name));
        let long = format!("wrap://host/{}", "a".repeat(65));
        assert_eq!(long.parse::<WrapUri>(), Err(UriError::Name));
        let max = format!("wrap://host/{}", "a".repeat(64));
        assert!(max.parse::<WrapUri>().is_ok());
    }

    #[test]
    fn serde_uses_the_string_form() {
        let uri: WrapUri = "wrap://agent/ci-07".parse().unwrap();
        let json = serde_json::to_string(&uri).unwrap();
        assert_eq!(json, "\"wrap://agent/ci-07\"");
        let back: WrapUri = serde_json::from_str(&json).unwrap();
        assert_eq!(back, uri);
        assert!(serde_json::from_str::<WrapUri>("\"wrap://agent/\"").is_err());
        assert!(serde_json::from_str::<WrapUri>("5").is_err());
    }

    #[test]
    fn ordering_is_by_class_then_name() {
        let a: WrapUri = "wrap://host/b".parse().unwrap();
        let b: WrapUri = "wrap://agent/a".parse().unwrap();
        assert!(a < b);
    }
}
