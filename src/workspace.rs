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

#[derive(Debug, Serialize)]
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

    pub fn create_new_directory(&self, input: &Path) -> Result<PathBuf, String> {
        if input.as_os_str().is_empty() || input.to_string_lossy().contains('\0') {
            return Err("output directory cannot be empty or contain a NUL byte".into());
        }
        let supplied = if input.is_absolute() {
            input.to_path_buf()
        } else {
            self.roots[0].join(input)
        };
        let candidate = normalize_lexical(&supplied)?;
        if candidate.exists() {
            return Err(format!(
                "refusing to replace existing output directory: {}",
                self.display_path(&candidate)
            ));
        }
        let parent = candidate
            .parent()
            .ok_or_else(|| "output directory has no parent".to_string())?;
        let mut ancestor = parent;
        while !ancestor.exists() {
            ancestor = ancestor
                .parent()
                .ok_or_else(|| "output directory has no existing ancestor".to_string())?;
        }
        self.ensure_confined(
            &ancestor
                .canonicalize()
                .map_err(|error| format!("cannot access output directory ancestor: {error}"))?,
        )?;
        fs::create_dir_all(parent)
            .map_err(|error| format!("cannot create output parent directory: {error}"))?;
        self.ensure_confined(
            &parent
                .canonicalize()
                .map_err(|error| format!("cannot access output parent directory: {error}"))?,
        )?;
        fs::create_dir(&candidate)
            .map_err(|error| format!("cannot create new output directory: {error}"))?;
        let canonical = candidate
            .canonicalize()
            .map_err(|error| format!("cannot verify output directory: {error}"))?;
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
