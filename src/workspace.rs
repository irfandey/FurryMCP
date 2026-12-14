use std::{
    fs,
    io::Write,
    path::{Component, Path, PathBuf},
    sync::Arc,
};

use serde::Serialize;
use walkdir::{DirEntry, WalkDir};

const IGNORED_DIRECTORIES: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    ".furrymcp",
    "artifacts",
    "broadcast",
    "cache",
    "coverage",
    "lib",
    "node_modules",
    "out",
    "target",
];
const SOURCE_EXTENSIONS: &[&str] = &["sol", "vy", "move", "rs"];
const DOCUMENT_EXTENSIONS: &[&str] = &[
    "sol", "vy", "move", "rs", "md", "markdown", "txt", "json", "jsonl", "toml", "yaml", "yml",
];
const PROJECT_FILES: &[&str] = &[
    "Anchor.toml",
    "Move.toml",
    "foundry.toml",
    "hardhat.config.ts",
    "hardhat.config.js",
    "Cargo.toml",
];

#[derive(Clone, Debug)]
pub struct Workspace {
    roots: Arc<Vec<PathBuf>>,
    max_source_bytes: usize,
}

#[derive(Debug, Serialize)]
pub struct SourceFile {
    pub path: PathBuf,
    pub display_path: String,
    pub size_bytes: u64,
    pub language: String,
}

pub type SolidityFile = SourceFile;

#[derive(Debug, Clone, Serialize)]
pub struct SkippedFile {
    pub path: String,
    pub reason: String,
}

#[derive(Debug, Default, Serialize)]
pub struct FileCollection {
    pub files: Vec<SourceFile>,
    pub skipped: Vec<SkippedFile>,
    pub truncated: bool,
}

impl Workspace {
    pub fn new(roots: Vec<PathBuf>, max_source_bytes: usize) -> Self {
        Self {
            roots: Arc::new(roots),
            max_source_bytes,
        }
    }

    pub fn roots(&self) -> &[PathBuf] {
        &self.roots
    }

    pub fn resolve(&self, input: &str) -> Result<PathBuf, String> {
        if input.trim().is_empty() {
            return Err("path cannot be empty".into());
        }
        if input.contains('\0') {
            return Err("path contains a NUL byte".into());
        }

        let candidate = self.candidate(input);
        let canonical = candidate
            .canonicalize()
            .map_err(|error| format!("cannot access {input}: {error}"))?;
        self.ensure_confined(&canonical)?;
        Ok(canonical)
    }

    pub fn resolve_solidity_file(&self, input: &str) -> Result<PathBuf, String> {
        let path = self.resolve_source_file(input)?;
        if path.extension().and_then(|value| value.to_str()) != Some("sol") {
            return Err(
                "read_solidity accepts only .sol files; use read_source for other ecosystems"
                    .into(),
            );
        }
        Ok(path)
    }

    pub fn resolve_source_file(&self, input: &str) -> Result<PathBuf, String> {
        let path = self.resolve(input)?;
        if !path.is_file() {
            return Err(format!("not a file: {}", self.display_path(&path)));
        }
        if language_for(&path).is_none() {
            return Err("unsupported source file; expected .sol, .vy, .move, or .rs".into());
        }
        Ok(path)
    }

    pub fn read_solidity(&self, input: &str) -> Result<(PathBuf, String), String> {
        let path = self.resolve_solidity_file(input)?;
        self.read_bounded(path)
    }

    pub fn read_source(&self, input: &str) -> Result<(PathBuf, String), String> {
        let path = self.resolve_source_file(input)?;
        self.read_bounded(path)
    }

    /// Read a UTF-8 document for local retrieval. This is deliberately separate from
    /// read_source so Markdown, policies, and JSON never weaken source-only APIs.
    pub fn read_document(&self, input: &str) -> Result<(PathBuf, String), String> {
        let path = self.resolve(input)?;
        if !path.is_file() {
            return Err(format!("not a file: {}", self.display_path(&path)));
        }
        if document_language(&path).is_none() {
            return Err(format!(
                "unsupported document extension for {}; expected source, Markdown, text, JSON, TOML, or YAML",
                self.display_path(&path)
            ));
        }
        self.read_bounded(path)
    }

    pub fn collect_document_files(
        &self,
        input: &str,
        max_files: usize,
    ) -> Result<FileCollection, String> {
        let root = self.resolve(input)?;
        let mut collection = FileCollection::default();
        if root.is_file() {
            self.push_document(&root, &mut collection)?;
            return Ok(collection);
        }
        let walker = WalkDir::new(&root)
            .follow_links(false)
            .into_iter()
            .filter_entry(|entry| !is_ignored(entry));
        for entry in walker {
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    collection.skipped.push(SkippedFile {
                        path: error
                            .path()
                            .map(|path| self.display_path(path))
                            .unwrap_or_else(|| "<unknown>".into()),
                        reason: error.to_string(),
                    });
                    continue;
                }
            };
            if !entry.file_type().is_file() || entry.file_type().is_symlink() {
                continue;
            }
            if document_language(entry.path()).is_none() {
                continue;
            }
            if collection.files.len() >= max_files.clamp(1, 500) {
                collection.truncated = true;
                break;
            }
            if let Err(reason) = self.push_document(entry.path(), &mut collection) {
                collection.skipped.push(SkippedFile {
                    path: self.display_path(entry.path()),
                    reason,
                });
            }
        }
        collection
            .files
            .sort_by(|left, right| left.display_path.cmp(&right.display_path));
        Ok(collection)
    }

    /// Return a stable root index and relative path without exposing host-specific
    /// absolute paths in persisted citations.
    pub fn path_identity(&self, path: &Path) -> Result<(usize, String), String> {
        for (index, root) in self.roots.iter().enumerate() {
            if let Ok(relative) = path.strip_prefix(root) {
                return Ok((index, relative.display().to_string()));
            }
        }
        Err("cannot create a citation outside configured roots".into())
    }

    /// Create only FurryMCP's private mutable-state directory. Generated reports
    /// and PoCs continue to use create_new and are never overwritten.
    pub fn state_directory(&self) -> Result<PathBuf, String> {
        let metadata_directory = self.roots[0].join(".furrymcp");
        let state_directory = metadata_directory.join("state");
        for directory in [&metadata_directory, &state_directory] {
            match fs::symlink_metadata(directory) {
                Ok(metadata) => {
                    if metadata.file_type().is_symlink() || !metadata.is_dir() {
                        return Err(format!(
                            "state directory must be a real directory, not a symlink or file: {}",
                            directory.display()
                        ));
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    fs::create_dir(directory).map_err(|create_error| {
                        format!("cannot create {}: {create_error}", directory.display())
                    })?;
                }
                Err(error) => {
                    return Err(format!("cannot inspect {}: {error}", directory.display()));
                }
            }
            let canonical = directory
                .canonicalize()
                .map_err(|error| format!("cannot verify state directory: {error}"))?;
            self.ensure_confined(&canonical)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&canonical, fs::Permissions::from_mode(0o700))
                    .map_err(|error| format!("cannot restrict state directory: {error}"))?;
            }
        }
        state_directory
            .canonicalize()
            .map_err(|error| error.to_string())
    }

    fn read_bounded(&self, path: PathBuf) -> Result<(PathBuf, String), String> {
        let metadata = fs::metadata(&path).map_err(|error| error.to_string())?;
        if metadata.len() > self.max_source_bytes as u64 {
            return Err(format!(
                "source file exceeds the {} byte limit",
                self.max_source_bytes
            ));
        }
        let source = fs::read_to_string(&path)
            .map_err(|error| format!("cannot read {}: {error}", self.display_path(&path)))?;
        Ok((path, source))
    }

    pub fn collect_solidity_files(
        &self,
        input: &str,
        max_files: usize,
    ) -> Result<FileCollection, String> {
        self.collect(input, max_files, false)
    }

    pub fn collect_source_files(
        &self,
        input: &str,
        max_files: usize,
    ) -> Result<FileCollection, String> {
        self.collect(input, max_files, true)
    }

    fn collect(
        &self,
        input: &str,
        max_files: usize,
        multichain: bool,
    ) -> Result<FileCollection, String> {
        let root = self.resolve(input)?;
        let mut collection = FileCollection::default();

        if root.is_file() {
            self.push_file(&root, &mut collection, multichain)?;
            return Ok(collection);
        }

        let walker = WalkDir::new(&root)
            .follow_links(false)
            .into_iter()
            .filter_entry(|entry| !is_ignored(entry));

        for entry in walker {
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    collection.skipped.push(SkippedFile {
                        path: error
                            .path()
                            .map(|path| self.display_path(path))
                            .unwrap_or_else(|| "<unknown>".into()),
                        reason: error.to_string(),
                    });
                    continue;
                }
            };
            if !entry.file_type().is_file() || entry.file_type().is_symlink() {
                continue;
            }
            if !is_wanted_file(entry.path(), multichain) {
                continue;
            }
            if collection.files.len() >= max_files.clamp(1, 1000) {
                collection.truncated = true;
                break;
            }
            if let Err(reason) = self.push_file(entry.path(), &mut collection, multichain) {
                collection.skipped.push(SkippedFile {
                    path: self.display_path(entry.path()),
                    reason,
                });
            }
        }

        collection
            .files
            .sort_by(|left, right| left.display_path.cmp(&right.display_path));
        Ok(collection)
    }

    pub fn write_new_text_file(&self, input: &str, content: &str) -> Result<PathBuf, String> {
        if input.trim().is_empty() || input.contains('\0') {
            return Err("output path cannot be empty or contain a NUL byte".into());
        }
        if content.len() > self.max_source_bytes {
            return Err(format!(
                "output exceeds the {} byte limit",
                self.max_source_bytes
            ));
        }
        let candidate = normalize_lexical(&self.candidate(input))?;
        let mut ancestor = candidate.as_path();
        while !ancestor.exists() {
            ancestor = ancestor
                .parent()
                .ok_or_else(|| "output has no existing parent directory".to_string())?;
        }
        let canonical_ancestor = ancestor
            .canonicalize()
            .map_err(|error| format!("cannot access output ancestor: {error}"))?;
        self.ensure_confined(&canonical_ancestor)?;
        if candidate.exists() {
            return Err(format!(
                "refusing to overwrite existing file: {}",
                self.display_path(&candidate)
            ));
        }
        let parent = candidate
            .parent()
            .ok_or_else(|| "output has no parent directory".to_string())?;
        fs::create_dir_all(parent)
            .map_err(|error| format!("cannot create output directory: {error}"))?;
        let canonical_parent = parent
            .canonicalize()
            .map_err(|error| format!("cannot access output directory: {error}"))?;
        self.ensure_confined(&canonical_parent)?;
        let mut output = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
            .map_err(|error| {
                format!(
                    "cannot create {} without overwriting: {error}",
                    candidate.display()
                )
            })?;
        output
            .write_all(content.as_bytes())
            .map_err(|error| format!("cannot write {}: {error}", candidate.display()))?;
        let canonical = candidate
            .canonicalize()
            .map_err(|error| format!("cannot verify written output: {error}"))?;
        self.ensure_confined(&canonical)?;
        Ok(canonical)
    }

    pub fn display_path(&self, path: &Path) -> String {
        for root in self.roots.iter() {
            if let Ok(relative) = path.strip_prefix(root) {
                return if relative.as_os_str().is_empty() {
                    ".".into()
                } else {
                    relative.display().to_string()
                };
            }
        }
        path.display().to_string()
    }

    fn candidate(&self, input: &str) -> PathBuf {
        let supplied = Path::new(input);
        if supplied.is_absolute() {
            supplied.to_path_buf()
        } else {
            self.roots[0].join(supplied)
        }
    }

    fn ensure_confined(&self, path: &Path) -> Result<(), String> {
        if !self.roots.iter().any(|root| path.starts_with(root)) {
            return Err("path escapes every configured allowed root".into());
        }
        Ok(())
    }

    fn push_file(
        &self,
        path: &Path,
        collection: &mut FileCollection,
        multichain: bool,
    ) -> Result<(), String> {
        let canonical = path
            .canonicalize()
            .map_err(|error| format!("cannot canonicalize path: {error}"))?;
        self.ensure_confined(&canonical)?;
        if !is_wanted_file(&canonical, multichain) {
            return Err(if multichain {
                "not a supported source or project file".into()
            } else {
                "not a Solidity source file".into()
            });
        }
        let metadata = fs::metadata(&canonical).map_err(|error| error.to_string())?;
        if metadata.len() > self.max_source_bytes as u64 {
            return Err(format!(
                "file exceeds the {} byte limit",
                self.max_source_bytes
            ));
        }
        collection.files.push(SourceFile {
            display_path: self.display_path(&canonical),
            path: canonical.clone(),
            size_bytes: metadata.len(),
            language: language_for(&canonical).unwrap_or("project").into(),
        });
        Ok(())
    }

    fn push_document(&self, path: &Path, collection: &mut FileCollection) -> Result<(), String> {
        let canonical = path
            .canonicalize()
            .map_err(|error| format!("cannot canonicalize path: {error}"))?;
        self.ensure_confined(&canonical)?;
        let language = document_language(&canonical)
            .ok_or_else(|| "not a supported retrieval document".to_string())?;
        let metadata = fs::symlink_metadata(&canonical).map_err(|error| error.to_string())?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err("retrieval documents must be real files, not symlinks".into());
        }
        if metadata.len() > self.max_source_bytes as u64 {
            return Err(format!(
                "file exceeds the {} byte limit",
                self.max_source_bytes
            ));
        }
        collection.files.push(SourceFile {
            display_path: self.display_path(&canonical),
            path: canonical,
            size_bytes: metadata.len(),
            language: language.into(),
        });
        Ok(())
    }
}

fn is_wanted_file(path: &Path, multichain: bool) -> bool {
    let extension = path.extension().and_then(|value| value.to_str());
    if multichain {
        extension.is_some_and(|value| SOURCE_EXTENSIONS.contains(&value))
            || path
                .file_name()
                .and_then(|value| value.to_str())
                .is_some_and(|name| PROJECT_FILES.contains(&name))
    } else {
        extension == Some("sol")
    }
}

pub fn language_for(path: &Path) -> Option<&'static str> {
    match path.extension().and_then(|value| value.to_str()) {
        Some("sol") => Some("solidity"),
        Some("vy") => Some("vyper"),
        Some("move") => Some("move"),
        Some("rs") => Some("rust"),
        _ => None,
    }
}

pub fn document_language(path: &Path) -> Option<&'static str> {
    let extension = path.extension()?.to_str()?.to_ascii_lowercase();
    if !DOCUMENT_EXTENSIONS.contains(&extension.as_str()) {
        return None;
    }
    Some(match extension.as_str() {
        "sol" => "solidity",
        "vy" => "vyper",
        "move" => "move",
        "rs" => "rust",
        "md" | "markdown" => "markdown",
        "txt" => "text",
        "json" | "jsonl" => "json",
        "toml" => "toml",
        "yaml" | "yml" => "yaml",
        _ => unreachable!(),
    })
}

fn normalize_lexical(path: &Path) -> Result<PathBuf, String> {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() {
                    return Err("output path escapes its filesystem root".into());
                }
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    Ok(normalized)
}

fn is_ignored(entry: &DirEntry) -> bool {
    entry.depth() > 0
        && entry.file_type().is_dir()
        && entry
            .file_name()
            .to_str()
            .is_some_and(|name| IGNORED_DIRECTORIES.contains(&name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confines_paths_and_ignores_build_output() {
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("audit");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join("out")).unwrap();
        fs::write(root.join("src/Vault.sol"), "contract Vault {}").unwrap();
        fs::write(root.join("out/Generated.sol"), "contract Generated {}").unwrap();
        fs::write(parent.path().join("Outside.sol"), "contract Outside {}").unwrap();

        let workspace = Workspace::new(vec![root.canonicalize().unwrap()], 1024 * 1024);
        let files = workspace.collect_solidity_files(".", 10).unwrap();
        assert_eq!(files.files.len(), 1);
        assert_eq!(files.files[0].display_path, "src/Vault.sol");
        assert!(workspace.resolve("../Outside.sol").is_err());
    }

    #[test]
    fn rejects_non_source_reads() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("notes.txt"), "secret").unwrap();
        let workspace = Workspace::new(vec![root.path().canonicalize().unwrap()], 1024);
        assert!(workspace.read_solidity("notes.txt").is_err());
        assert!(workspace.read_source("notes.txt").is_err());
    }

    #[test]
    fn discovers_multichain_sources_and_writes_confined_outputs() {
        let root = tempfile::tempdir().unwrap();
        for (name, source) in [
            ("Vault.sol", "contract Vault {}"),
            ("vault.vy", "# @version 0.4.0"),
            ("lib.rs", "pub fn handler() {}"),
            ("module.move", "module 0x1::vault {}"),
            ("Anchor.toml", "[provider]\ncluster = \"localnet\""),
        ] {
            fs::write(root.path().join(name), source).unwrap();
        }
        let workspace = Workspace::new(vec![root.path().canonicalize().unwrap()], 1024 * 1024);
        let files = workspace.collect_source_files(".", 20).unwrap();
        assert_eq!(files.files.len(), 5);
        assert_eq!(
            workspace.read_source("vault.vy").unwrap().1,
            "# @version 0.4.0"
        );
        let written = workspace
            .write_new_text_file("reports/audit.md", "# Audit")
            .unwrap();
        assert!(written.ends_with("reports/audit.md"));
        assert!(workspace
            .write_new_text_file("reports/audit.md", "replace")
            .is_err());
    }
}
