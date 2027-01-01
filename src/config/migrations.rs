use std::fs;
use std::io;
use std::path::Path;

use serde_norway::Value;

pub struct MigrationStep {
    pub version: &'static str,
    pub apply: fn(&Path) -> io::Result<()>,
}

pub const MIGRATION_STEPS: &[MigrationStep] = &[];

pub fn run(path: &Path, steps: &[MigrationStep]) -> io::Result<()> {
    super::with_file_lock(path, || run_locked(path, steps))
}

fn run_locked(path: &Path, steps: &[MigrationStep]) -> io::Result<()> {
    let Some(mut recorded) = super::recorded_spec_version(path)? else {
        return Ok(());
    };
    for step in steps {
        if recorded.as_str() >= step.version {
            continue;
        }
        (step.apply)(path)?;
        write_record(path, step.version)?;
        recorded = step.version.to_string();
    }
    Ok(())
}

fn write_record(path: &Path, version: &str) -> io::Result<()> {
    let content = fs::read_to_string(path)?;
    let mut value: Value = serde_norway::from_str(&content)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;
    let Some(root) = value.as_mapping_mut() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "config root must be a mapping",
        ));
    };
    root.insert("spec_version".into(), version.into());
    let output =
        serde_norway::to_string(&value).map_err(|error| io::Error::other(error.to_string()))?;
    super::write_atomic_owner_only(path, &output)
}

#[cfg(test)]
mod tests {
    use super::{MigrationStep, run};
    use std::fs;
    use std::io;
    use std::path::Path;

    fn fixture_step(path: &Path) -> io::Result<()> {
        let mut value: serde_norway::Value =
            serde_norway::from_str(&fs::read_to_string(path)?).unwrap();
        value["fixture_applied"] = true.into();
        fs::write(path, serde_norway::to_string(&value).unwrap())
    }

    fn failing_step(_: &Path) -> io::Result<()> {
        Err(io::Error::other("fixture failure"))
    }

    #[test]
    fn shipped_migration_list_is_empty_and_does_not_write() {
        let directory = crate::common::test_support::unique_dir("migration-empty");
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join("config.yaml");
        fs::write(&path, "port: 8123\n").unwrap();
        run(&path, super::MIGRATION_STEPS).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "port: 8123\n");
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn fixture_step_records_its_version_only_after_success() {
        let directory = crate::common::test_support::unique_dir("migration-fixture");
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join("config.yaml");
        fs::write(&path, "spec_version: '202612310000'\nport: 8123\n").unwrap();
        let fixture = [MigrationStep {
            version: "202612311211",
            apply: fixture_step,
        }];
        run(&path, &fixture).unwrap();
        let value: serde_norway::Value =
            serde_norway::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(value["spec_version"].as_str(), Some("202612311211"));
        assert_eq!(value["fixture_applied"].as_bool(), Some(true));
        let failure = [MigrationStep {
            version: "202612311212",
            apply: failing_step,
        }];
        assert!(run(&path, &failure).is_err());
        let value: serde_norway::Value =
            serde_norway::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(value["spec_version"].as_str(), Some("202612311211"));
        fs::remove_dir_all(directory).unwrap();
    }
}
