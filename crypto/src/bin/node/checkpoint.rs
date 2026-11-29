use std::fs;
use std::path::{Path, PathBuf};

fn current(root: &Path) -> Result<Option<&'static str>, String> {
    match fs::read_to_string(root.join("chain-current")) {
        Ok(slot) => match slot.as_str() {
            "chain-a" => Ok(Some("chain-a")),
            "chain-b" => Ok(Some("chain-b")),
            _ => Err("invalid chain checkpoint selector".into()),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

pub(super) fn active(root: &Path) -> Result<PathBuf, String> {
    Ok(current(root)?.map_or_else(|| root.to_owned(), |s| root.join(s)))
}

/// Publish all chain files as one generation. Mempool storage remains independent.
pub(super) fn write(
    root: &Path,
    write_files: impl FnOnce(&Path) -> Result<(), String>,
) -> Result<(), String> {
    let slot = if current(root)? == Some("chain-a") {
        "chain-b"
    } else {
        "chain-a"
    };
    let next = root.join(slot);
    fs::create_dir_all(&next).map_err(|e| e.to_string())?;
    write_files(&next)?;
    for name in [
        "balance.jsonl",
        "sc_meta.jsonl",
        "genesis.json",
        "blocks.jsonl",
        "contract-views.json",
        "account-history.json",
        "height",
    ] {
        fs::OpenOptions::new()
            .write(true)
            .open(next.join(name))
            .and_then(|f| f.sync_all())
            .map_err(|e| e.to_string())?;
    }
    #[cfg(unix)]
    fs::File::open(&next)
        .and_then(|dir| dir.sync_all())
        .map_err(|e| e.to_string())?;
    let pointer = root.join("chain-current.tmp");
    fs::write(&pointer, slot).map_err(|e| e.to_string())?;
    fs::OpenOptions::new()
        .write(true)
        .open(&pointer)
        .and_then(|f| f.sync_all())
        .map_err(|e| e.to_string())?;
    fs::rename(pointer, root.join("chain-current")).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    fs::File::open(root)
        .and_then(|dir| dir.sync_all())
        .map_err(|e| e.to_string())?;
    Ok(())
}
