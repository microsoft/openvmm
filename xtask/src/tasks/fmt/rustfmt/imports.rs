// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Split module imports before rustfmt sorts them. Never combine separate
//! declarations: identical paths may have different cfg conditions.

use anyhow::Context;
use std::path::Path;
use syn::Item;
use syn::UseTree;
use syn::spanned::Spanned;

pub(super) fn check(path: &Path, fix: bool) -> anyhow::Result<bool> {
    let mut source = fs_err::read_to_string(path)?;
    // Avoid parsing the whole workspace for a rare construct.
    if !source.match_indices('{').any(|(i, _)| {
        let before = source[..i].trim_end();
        before.ends_with("::")
            || before.ends_with("use")
            || before.ends_with("*/")
            || before
                .lines()
                .next_back()
                .is_some_and(|line| line.contains("//"))
    }) {
        return Ok(false);
    }
    // syn strips the BOM and shebang before computing byte offsets.
    let body = source.trim_start_matches('\u{feff}');
    let file = syn::parse_file(body).with_context(|| format!("parsing {}", path.display()))?;
    let offset = source.len() - body.len() + file.shebang.as_ref().map_or(0, String::len);
    let mut imports = Vec::new();
    collect(&file.items, &mut imports);
    let mut failed = false;
    let mut modified = false;
    // Replace from the end so earlier byte offsets stay valid.
    for item in imports.into_iter().rev() {
        let range = item.span().byte_range();
        if fix && let Some(text) = split(item, &source[offset..]) {
            source.replace_range(offset + range.start..offset + range.end, &text);
            modified = true;
        } else {
            log::error!(
                "{}:{}: split this module-level use into one import per statement{}",
                path.display(),
                item.use_token.span.start().line,
                if fix { " manually" } else { "" },
            );
            failed = true;
        }
    }
    if modified {
        fs_err::write(path, source)?;
    }
    Ok(failed)
}

fn collect<'a>(items: &'a [Item], imports: &mut Vec<&'a syn::ItemUse>) {
    for item in items {
        match item {
            Item::Mod(module) if let Some((_, items)) = &module.content => collect(items, imports),
            Item::Use(item) if grouped(&item.tree) => imports.push(item),
            _ => {}
        }
    }
}

fn grouped(tree: &UseTree) -> bool {
    match tree {
        UseTree::Path(path) => grouped(&path.tree),
        UseTree::Group(group) => group.items.len() > 1 || group.items.iter().any(grouped),
        _ => false,
    }
}

fn split(item: &syn::ItemUse, source: &str) -> Option<String> {
    let range = item.span().byte_range();
    let text = &source[range.clone()];
    if item.attrs.iter().any(|attr| !attr.path().is_ident("cfg"))
        || text.contains("//")
        || text.contains("/*")
        || source[range.end..]
            .trim_start_matches([' ', '\t'])
            .starts_with('/')
    {
        return None;
    }
    // `use{a, b}` needs a separator once the opening brace is gone.
    let prefix = &source[range.start..item.use_token.span.byte_range().end];
    let prefix = if item.leading_colon.is_some() {
        format!("{prefix} ::")
    } else {
        format!("{prefix} ")
    };
    let mut lines = Vec::new();
    expand(&item.tree, &prefix, &mut lines)?;
    Some(lines.join("\n"))
}

fn expand(tree: &UseTree, prefix: &str, lines: &mut Vec<String>) -> Option<()> {
    match tree {
        UseTree::Path(path) => expand(&path.tree, &format!("{prefix}{}::", path.ident), lines)?,
        UseTree::Group(group) => {
            if group.items.is_empty() {
                return None;
            }
            for child in &group.items {
                expand(child, prefix, lines)?;
            }
        }
        UseTree::Glob(_) => lines.push(format!("{prefix}*;")),
        // Keep the braces: `use path::{self}` imports only the type namespace.
        UseTree::Name(name) if name.ident == "self" => lines.push(format!("{prefix}{{self}};")),
        UseTree::Rename(rename) if rename.ident == "self" => {
            lines.push(format!("{prefix}{{self as {}}};", rename.rename));
        }
        UseTree::Name(name) => lines.push(format!("{prefix}{};", name.ident)),
        UseTree::Rename(rename) => {
            lines.push(format!("{prefix}{} as {};", rename.ident, rename.rename));
        }
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::check;
    use test_with_tracing::test;

    #[test]
    fn preserves_conditions_and_scope() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lib.rs");
        let source = "\u{feff}#!/usr/bin/env rust-script\n// \u{2603}\n\
            #[cfg(unix)]\nuse a::{B, c::{D as E, *}};\n\
            #[cfg(windows)]\nuse a::B;\n\
            mod m { pub(crate) use ::a::{B, C}; }\n\
            fn f() { use a::{B, C}; }\n";
        fs_err::write(&path, source).unwrap();
        assert!(check(&path, false).unwrap());
        assert_eq!(fs_err::read_to_string(&path).unwrap(), source);
        assert!(!check(&path, true).unwrap());
        assert_eq!(
            fs_err::read_to_string(&path).unwrap(),
            "\u{feff}#!/usr/bin/env rust-script\n// \u{2603}\n\
             #[cfg(unix)]\nuse a::B;\n#[cfg(unix)]\nuse a::c::D as E;\n#[cfg(unix)]\nuse a::c::*;\n\
             #[cfg(windows)]\nuse a::B;\n\
             mod m { pub(crate) use ::a::B;\npub(crate) use ::a::C; }\n\
             fn f() { use a::{B, C}; }\n"
        );
        assert!(!check(&path, false).unwrap());
    }

    #[test]
    fn splits_unformatted_root_group_without_joining_tokens() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lib.rs");
        fs_err::write(&path, "use{b::C,a::r#type};").unwrap();
        assert!(!check(&path, true).unwrap());
        assert_eq!(
            fs_err::read_to_string(&path).unwrap(),
            "use b::C;\nuse a::r#type;"
        );
        assert!(!check(&path, false).unwrap());
    }

    #[test]
    fn preserves_type_only_self_imports() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lib.rs");
        fs_err::write(
            &path,
            "use crate::create::{self, CreateParams, inner::{self as alias, Item}};",
        )
        .unwrap();
        assert!(!check(&path, true).unwrap());
        assert_eq!(
            fs_err::read_to_string(&path).unwrap(),
            "use crate::create::{self};\nuse crate::create::CreateParams;\n\
             use crate::create::inner::{self as alias};\nuse crate::create::inner::Item;"
        );
        assert!(!check(&path, false).unwrap());
    }

    #[test]
    fn requires_manual_review() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lib.rs");
        for source in [
            "use a::{B, /* keep */ C};",
            "use a::{B, C}; // keep",
            "#[cfg_attr(test, allow(unused))] use a::{B, C};",
        ] {
            fs_err::write(&path, source).unwrap();
            assert!(check(&path, true).unwrap(), "{source}");
            assert_eq!(fs_err::read_to_string(&path).unwrap(), source);
        }
    }
}
