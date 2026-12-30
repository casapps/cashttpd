use std::path::PathBuf;

fn idea_value(key: &str) -> String {
    include_str!("../../IDEA.md")
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            (name.trim() == key).then(|| value.trim().to_string())
        })
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| panic!("IDEA.md must define {key} for project-scoped test storage"))
}

pub(crate) fn root() -> PathBuf {
    let temp = std::env::var_os("TMPDIR")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/tmp")))
        .unwrap_or_else(|| panic!("TMPDIR or HOME must be set for project-scoped test storage"));
    let root = temp
        .join(idea_value("internal_org"))
        .join(idea_value("internal_name"))
        .join("runs");
    std::fs::create_dir_all(&root).expect("create project-scoped test directory");
    root
}

pub(crate) fn unique_dir(name: &str) -> PathBuf {
    root().join(format!(
        "{}-{name}-{}-{}",
        idea_value("internal_name"),
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock is after UNIX epoch")
            .as_nanos()
    ))
}
