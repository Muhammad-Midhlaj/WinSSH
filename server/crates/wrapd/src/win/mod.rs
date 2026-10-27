//! All Win32 access of `wrapd` (INTERFACES.md, `win`). This is the only module tree that
//! contains `unsafe`; every `unsafe` block carries a `// SAFETY:` comment.

pub mod accounts;
pub mod acl;
pub mod codepage;
pub mod env;
pub mod eventlog;
pub mod handle;
pub mod impersonate;
pub mod job;
pub mod notepipe;
pub mod paths;
pub mod pipes;
pub mod privileges;
pub mod process;
pub mod selftest;
pub mod service;
pub mod sid;
pub mod token;
pub mod vhdx;
pub mod winsta;
