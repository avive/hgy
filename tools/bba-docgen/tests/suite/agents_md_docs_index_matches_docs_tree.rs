//! Contract (docs/agent-docs-site-spec.md §9.7): the compact docs index in `open/AGENTS.md`
//! lists exactly the docs pages outside the generated `api/schemas/` and `errors/` families,
//! so agents working on the repo never follow a stale path.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

fn walk(dir: &Path, root: &Path, out: &mut BTreeSet<String>) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            walk(&path, root, out)?;
        } else if let Some(stem) = path
            .extension()
            .filter(|e| *e == "md")
            .and(path.file_stem())
            // Starlight's docs loader skips files whose names start with `_` (a draft held until
            // its release's cut), so they are not pages and need no index line.
            .filter(|s| !s.to_string_lossy().starts_with('_'))
        {
            let rel = path
                .parent()
                .and_then(|p| p.strip_prefix(root).ok())
                .unwrap_or(root);
            let dir = rel.to_string_lossy().replace('\\', "/");
            if dir == "api/schemas" || dir == "errors" {
                continue;
            }
            let dir = if dir.is_empty() { ".".to_string() } else { dir };
            out.insert(format!("{dir}/{}", stem.to_string_lossy()));
        }
    }
    Ok(())
}

#[test]
fn agents_md_docs_index_matches_docs_tree() -> Result<(), Box<dyn std::error::Error>> {
    let open = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let agents = std::fs::read_to_string(open.join("AGENTS.md"))?;
    let block = agents
        .split("<!-- docs-index:start -->")
        .nth(1)
        .and_then(|rest| rest.split("<!-- docs-index:end -->").next())
        .ok_or("AGENTS.md lacks the docs-index markers")?;
    let mut listed = BTreeSet::new();
    for line in block.lines().filter(|l| l.starts_with('|')) {
        let (dir, files) = line[1..].split_once(':').ok_or("index line lacks `:`")?;
        let files = files.trim().trim_start_matches('{').trim_end_matches('}');
        for file in files.split(',') {
            listed.insert(format!("{dir}/{file}"));
        }
    }
    let root = open.join("docs-site/src/content/docs");
    let mut actual = BTreeSet::new();
    walk(&root, &root, &mut actual)?;
    let missing: Vec<_> = actual.difference(&listed).collect();
    let stale: Vec<_> = listed.difference(&actual).collect();
    assert!(
        missing.is_empty() && stale.is_empty(),
        "update the docs index in open/AGENTS.md: missing {missing:?}, stale {stale:?}"
    );
    Ok(())
}
