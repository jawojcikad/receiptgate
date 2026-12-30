use crate::crypto::{sha256_bytes, sha256_file};
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileEntry {
    pub kind: String,
    pub sha256: String,
    pub bytes: u64,
    pub executable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TreeSnapshot {
    pub file_count: usize,
    pub total_bytes: u64,
    pub merkle_root_sha256: String,
    #[serde(skip)]
    pub files: BTreeMap<String, FileEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModifiedFile {
    pub path: String,
    pub before_sha256: String,
    pub after_sha256: String,
    pub before_bytes: u64,
    pub after_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddedOrDeletedFile {
    pub path: String,
    pub sha256: String,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TreeDiff {
    pub added: Vec<AddedOrDeletedFile>,
    pub modified: Vec<ModifiedFile>,
    pub deleted: Vec<AddedOrDeletedFile>,
    pub total_changed_bytes: u64,
    pub diff_sha256: String,
}

impl TreeDiff {
    pub fn all_changed_paths(&self) -> Vec<&str> {
        let mut out =
            Vec::with_capacity(self.added.len() + self.modified.len() + self.deleted.len());
        for a in &self.added {
            out.push(a.path.as_str());
        }
        for m in &self.modified {
            out.push(m.path.as_str());
        }
        for d in &self.deleted {
            out.push(d.path.as_str());
        }
        out
    }
}

/// Safely resolves a relative path inside `workspace`, rejecting absolute paths and `..` escapes.
pub fn safe_workspace_join(workspace: &Path, rel: &str) -> Result<PathBuf, String> {
    if rel.is_empty() {
        return Err("path cannot be empty".to_string());
    }
    let p = Path::new(rel);
    if p.is_absolute() {
        return Err(format!(
            "path '{}' must be relative to workspace, not absolute",
            rel
        ));
    }
    let mut clean = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::Normal(seg) => clean.push(seg),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(format!("path '{}' cannot contain '..' traversal", rel));
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(format!("path '{}' must be relative to workspace", rel));
            }
        }
    }
    Ok(workspace.join(clean))
}

/// Resolves an existing file inside `workspace` and rejects symlinks escaping outside `workspace`.
pub fn safe_workspace_existing_file(workspace: &Path, rel: &str) -> Result<PathBuf, String> {
    let joined = safe_workspace_join(workspace, rel)?;
    let canon_ws =
        fs::canonicalize(workspace).map_err(|e| format!("cannot canonicalize workspace: {}", e))?;
    let canon_target = fs::canonicalize(&joined)
        .map_err(|e| format!("cannot resolve '{}': {}", rel, e))?;
    if !canon_target.starts_with(&canon_ws) {
        return Err(format!(
            "symlink escape blocked: '{}' resolves outside workspace to '{}'",
            rel,
            canon_target.display()
        ));
    }
    Ok(canon_target)
}

pub fn default_ignore_globs() -> Vec<String> {
    // Ignore git object/index/ref churn while keeping `.git/hooks/**` and `.git/config` visible to diff/deny rules!
    vec![
        ".git/objects".to_string(),
        ".git/objects/**".to_string(),
        ".git/refs".to_string(),
        ".git/refs/**".to_string(),
        ".git/logs".to_string(),
        ".git/logs/**".to_string(),
        ".git/index".to_string(),
        ".git/index.lock".to_string(),
        ".git/HEAD".to_string(),
        ".git/FETCH_HEAD".to_string(),
        ".git/ORIG_HEAD".to_string(),
        ".git/COMMIT_EDITMSG".to_string(),
        ".git/packed-refs".to_string(),
        ".git/info".to_string(),
        ".git/info/**".to_string(),
        ".receiptgate".to_string(),
        ".receiptgate/**".to_string(),
        "target".to_string(),
        "target/**".to_string(),
        "node_modules".to_string(),
        "node_modules/**".to_string(),
        "*.receipt.json".to_string(),
        "**/*.receipt.json".to_string(),
        "*.receipt.md".to_string(),
        "**/*.receipt.md".to_string(),
    ]
}

/// Escapes glob metacharacters (including `\` on Unix) so a literal relative path cannot act as a wildcard in `GlobSet`.
pub fn escape_glob_literal(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 8);
    for ch in raw.chars() {
        if ch == '\\' {
            out.push_str("\\\\");
        } else if matches!(ch, '*' | '?' | '[' | ']' | '{' | '}') {
            out.push('[');
            out.push(ch);
            out.push(']');
        } else {
            out.push(ch);
        }
    }
    out
}

/// Returns true iff `pat` is an unambiguous literal relative path produced by `escape_glob_literal`
/// (i.e. contains no unescaped wildcards, escapes, or character classes and no path traversal).
#[cfg(test)]
pub fn is_escaped_literal_glob(pat: &str) -> bool {
    unescape_literal_glob(pat).is_some()
}

/// Unescapes a pattern produced by `escape_glob_literal`, returning `None` if it contains
/// any unescaped wildcard, character class, bare backslash, NUL, or path traversal.
pub fn unescape_literal_glob(pat: &str) -> Option<String> {
    if pat.is_empty() || pat.starts_with('/') {
        return None;
    }
    let mut unescaped = String::with_capacity(pat.len());
    let mut chars = pat.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '*' | '?' | '{' | '}' | ']' => return None,
            '\\' => {
                if chars.next() != Some('\\') {
                    return None;
                }
                unescaped.push('\\');
            }
            '[' => {
                let inner = chars.next()?;
                if !matches!(inner, '*' | '?' | '[' | ']' | '{' | '}') {
                    return None;
                }
                if chars.next() != Some(']') {
                    return None;
                }
                unescaped.push(inner);
            }
            other => unescaped.push(other),
        }
    }
    if unescaped.contains('\0') {
        return None;
    }
    if Path::new(&unescaped)
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::RootDir | Component::Prefix(_)))
    {
        return None;
    }
    Some(unescaped)
}

pub fn build_globset(patterns: &[String]) -> Result<GlobSet, String> {
    let mut builder = GlobSetBuilder::new();
    for pat in patterns {
        // literal_separator(true): `*` must NOT cross `/` directory boundaries!
        let glob = GlobBuilder::new(pat)
            .literal_separator(true)
            .build()
            .map_err(|e| format!("invalid glob '{}': {}", pat, e))?;
        builder.add(glob);
    }
    builder
        .build()
        .map_err(|e| format!("failed to compile globset: {}", e))
}

pub fn snapshot_workspace(root: &Path, ignore_patterns: &[String]) -> Result<TreeSnapshot, String> {
    let ignores = build_globset(ignore_patterns)?;
    let mut files = BTreeMap::new();
    walk_dir(root, root, &ignores, &mut files)
        .map_err(|e| format!("failed to snapshot workspace {}: {}", root.display(), e))?;

    let mut total_bytes: u64 = 0;
    // Unambiguous length-prefixed & kind-tagged canonical manifest
    let mut manifest = String::new();
    for (rel, entry) in &files {
        total_bytes = total_bytes.saturating_add(entry.bytes);
        manifest.push_str(&format!(
            "{}:{}:{}|{}|{}|{}\n",
            entry.kind,
            rel.len(),
            rel,
            entry.sha256,
            entry.bytes,
            if entry.executable { 'x' } else { '-' }
        ));
    }

    let merkle_root_sha256 = sha256_bytes(manifest.as_bytes());
    Ok(TreeSnapshot {
        file_count: files.len(),
        total_bytes,
        merkle_root_sha256,
        files,
    })
}

fn walk_dir(
    root: &Path,
    dir: &Path,
    ignores: &GlobSet,
    out: &mut BTreeMap<String, FileEntry>,
) -> io::Result<()> {
    let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let path = entry.path();
        let rel_path = path.strip_prefix(root).unwrap_or(&path);
        let Some(rel_raw) = rel_path.to_str() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "non-UTF-8 path in workspace cannot be hashed unambiguously: {:?}",
                    rel_path.as_os_str()
                ),
            ));
        };
        #[cfg(windows)]
        let rel_str = rel_raw.replace('\\', "/");
        #[cfg(not(windows))]
        let rel_str = rel_raw.to_string();

        if ignores.is_match(&rel_str) {
            continue;
        }

        let insert_unique = |map: &mut BTreeMap<String, FileEntry>,
                             key: String,
                             entry: FileEntry|
         -> io::Result<()> {
            if map.insert(key.clone(), entry).is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("duplicate canonical workspace path collision: '{}'", key),
                ));
            }
            Ok(())
        };

        let meta = fs::symlink_metadata(&path)?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            let target = fs::read_link(&path)?;
            let Some(target_str) = target.to_str() else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "non-UTF-8 symlink target at '{}': {:?}",
                        rel_str,
                        target.as_os_str()
                    ),
                ));
            };
            let hash = sha256_bytes(target_str.as_bytes());
            insert_unique(
                out,
                rel_str,
                FileEntry {
                    kind: "L".to_string(),
                    sha256: hash,
                    bytes: target_str.len() as u64,
                    executable: false,
                },
            )?;
        } else if ft.is_dir() {
            let before_len = out.len();
            walk_dir(root, &path, ignores, out)?;
            // Record empty directories so creating/deleting them is visible in Merkle diff & globs
            if out.len() == before_len {
                insert_unique(
                    out,
                    rel_str,
                    FileEntry {
                        kind: "D".to_string(),
                        sha256: sha256_bytes(b"dir"),
                        bytes: 0,
                        executable: false,
                    },
                )?;
            }
        } else if ft.is_file() {
            let hash = sha256_file(&path)?;
            let mode = meta.permissions().mode();
            insert_unique(
                out,
                rel_str,
                FileEntry {
                    kind: "F".to_string(),
                    sha256: hash,
                    bytes: meta.len(),
                    executable: (mode & 0o111) != 0,
                },
            )?;
        } else {
            // Hash special file types (FIFO, Unix socket, char/block device) WITHOUT opening them
            let kind = if ft.is_fifo() {
                "P"
            } else if ft.is_socket() {
                "S"
            } else if ft.is_char_device() {
                "C"
            } else if ft.is_block_device() {
                "B"
            } else {
                "?"
            };
            let desc = format!("special:{}:{:o}", kind, meta.permissions().mode());
            insert_unique(
                out,
                rel_str,
                FileEntry {
                    kind: kind.to_string(),
                    sha256: sha256_bytes(desc.as_bytes()),
                    bytes: 0,
                    executable: false,
                },
            )?;
        }
    }
    Ok(())
}

pub fn compute_diff_sha256(
    added: &[AddedOrDeletedFile],
    modified: &[ModifiedFile],
    deleted: &[AddedOrDeletedFile],
) -> String {
    let mut canonical = String::new();
    for a in added {
        canonical.push_str(&format!(
            "A:{}:{}|{}|{}\n",
            a.path.len(),
            a.path,
            a.sha256,
            a.bytes
        ));
    }
    for m in modified {
        canonical.push_str(&format!(
            "M:{}:{}|{}|{}|{}|{}\n",
            m.path.len(),
            m.path,
            m.before_sha256,
            m.after_sha256,
            m.before_bytes,
            m.after_bytes
        ));
    }
    for d in deleted {
        canonical.push_str(&format!(
            "D:{}:{}|{}|{}\n",
            d.path.len(),
            d.path,
            d.sha256,
            d.bytes
        ));
    }
    sha256_bytes(canonical.as_bytes())
}

pub fn diff_snapshots(before: &TreeSnapshot, after: &TreeSnapshot) -> TreeDiff {
    let mut added = Vec::new();
    let mut modified = Vec::new();
    let mut deleted = Vec::new();
    let mut total_changed_bytes: u64 = 0;

    let has_descendant = |files: &BTreeMap<String, FileEntry>, dir: &str| -> bool {
        let prefix = format!("{}/", dir);
        files
            .range(prefix.clone()..)
            .next()
            .is_some_and(|(k, _)| k.starts_with(&prefix))
    };

    for (path, after_entry) in &after.files {
        match before.files.get(path) {
            None => {
                // If an existing directory merely became empty because its files were deleted,
                // do not report the directory itself as newly added.
                if after_entry.kind == "D" && has_descendant(&before.files, path) {
                    continue;
                }
                total_changed_bytes = total_changed_bytes.saturating_add(after_entry.bytes.max(1));
                added.push(AddedOrDeletedFile {
                    path: path.clone(),
                    sha256: after_entry.sha256.clone(),
                    bytes: after_entry.bytes,
                });
            }
            Some(before_entry) => {
                if before_entry != after_entry {
                    let impact = before_entry.bytes.max(after_entry.bytes).max(1);
                    total_changed_bytes = total_changed_bytes.saturating_add(impact);
                    modified.push(ModifiedFile {
                        path: path.clone(),
                        before_sha256: before_entry.sha256.clone(),
                        after_sha256: after_entry.sha256.clone(),
                        before_bytes: before_entry.bytes,
                        after_bytes: after_entry.bytes,
                    });
                }
            }
        }
    }

    for (path, before_entry) in &before.files {
        if !after.files.contains_key(path) {
            // If a previously empty directory now contains newly added files,
            // do not report the directory as deleted.
            if before_entry.kind == "D" && has_descendant(&after.files, path) {
                continue;
            }
            total_changed_bytes = total_changed_bytes.saturating_add(before_entry.bytes.max(1));
            deleted.push(AddedOrDeletedFile {
                path: path.clone(),
                sha256: before_entry.sha256.clone(),
                bytes: before_entry.bytes,
            });
        }
    }

    let diff_sha256 = compute_diff_sha256(&added, &modified, &deleted);

    TreeDiff {
        added,
        modified,
        deleted,
        total_changed_bytes,
        diff_sha256,
    }
}
