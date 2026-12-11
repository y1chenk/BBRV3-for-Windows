use crate::config::Config;
use bbr3_ipc::{
    error::IpcError,
    protocol::ConfigFieldDiff,
    rules::{AccelerationRule, RuleId},
    schema::{ApplyEffect, ConfigFieldMeta, ConfigVersion, builtin_field_schemas},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

#[derive(Clone, Debug)]
pub struct ConfigSnapshot {
    pub version: ConfigVersion,
    pub active_profile_name: String,
    pub raw_toml: String,
    pub config: Config,
}

#[derive(Clone, Debug)]
pub struct TransactionOutcome {
    pub snapshot: ConfigSnapshot,
    pub diffs: Vec<ConfigFieldDiff>,
    pub hot_reloaded: Vec<String>,
    pub pending_restart: Vec<String>,
}

pub struct ConfigStore {
    path: PathBuf,
    profiles_dir: PathBuf,
    schemas: Vec<ConfigFieldMeta>,
    known_roots: BTreeSet<String>,
    current: ConfigSnapshot,
    pending_restart_fields: Vec<String>,
}

impl ConfigStore {
    /// # Errors
    /// Returns `IpcError` if the configuration file cannot be read, parsed, or validated.
    pub fn open(
        path: impl Into<PathBuf>,
        profiles_dir: impl Into<PathBuf>,
    ) -> Result<Self, IpcError> {
        let path = path.into();
        let profiles_dir = profiles_dir.into();
        let schemas = builtin_field_schemas();
        let known_roots = collect_known_roots(&schemas);

        let (raw_toml, config) = if path.exists() {
            let raw = fs::read_to_string(&path).map_err(|e| IpcError::Io(e.to_string()))?;
            let cfg = parse_and_validate_config(&raw)?;
            (raw, cfg)
        } else {
            let cfg = Config::default();
            let raw =
                toml::to_string_pretty(&cfg).map_err(|e| IpcError::Serialization(e.to_string()))?;
            (raw, cfg)
        };

        Ok(Self {
            path,
            profiles_dir,
            schemas,
            known_roots,
            current: ConfigSnapshot {
                version: ConfigVersion(1),
                active_profile_name: "default".into(),
                raw_toml,
                config,
            },
            pending_restart_fields: Vec::new(),
        })
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[must_use]
    pub fn profiles_dir(&self) -> &Path {
        &self.profiles_dir
    }

    #[must_use]
    pub fn schemas(&self) -> &[ConfigFieldMeta] {
        &self.schemas
    }

    #[must_use]
    pub const fn snapshot(&self) -> &ConfigSnapshot {
        &self.current
    }

    #[must_use]
    pub fn pending_restart_fields(&self) -> &[String] {
        &self.pending_restart_fields
    }

    pub fn clear_pending_restart(&mut self) {
        self.pending_restart_fields.clear();
    }

    /// Detect external CLI (`add-ip`/`remove-ip`) or manual text-editor edits so GUI transactions
    /// never clobber external updates silently.
    fn sync_external_disk_changes(&mut self) -> Result<(), IpcError> {
        if !self.path.exists() {
            return Ok(());
        }
        let disk_raw = fs::read_to_string(&self.path).map_err(|e| IpcError::Io(e.to_string()))?;
        if disk_raw != self.current.raw_toml {
            let disk_cfg = parse_and_validate_config(&disk_raw)?;
            self.current = ConfigSnapshot {
                version: ConfigVersion(self.current.version.0.saturating_add(1)),
                active_profile_name: self.current.active_profile_name.clone(),
                raw_toml: disk_raw,
                config: disk_cfg,
            };
        }
        Ok(())
    }

    fn verify_version(&mut self, expected: ConfigVersion) -> Result<(), IpcError> {
        self.sync_external_disk_changes()?;
        if self.current.version != expected {
            return Err(IpcError::ConfigVersionConflict {
                expected: expected.0,
                actual: self.current.version.0,
            });
        }
        Ok(())
    }

    /// # Errors
    /// Returns `IpcError` if the proposed TOML fails parsing or validation.
    pub fn preview_diff(&self, proposed_toml: &str) -> Result<Vec<ConfigFieldDiff>, IpcError> {
        let merged_raw =
            merge_preserving_unknown(&self.current.raw_toml, proposed_toml, &self.known_roots)?;
        let candidate = parse_and_validate_config(&merged_raw)?;
        compute_diffs(&self.current.config, &candidate, &self.schemas)
    }

    /// # Errors
    /// Returns `IpcError` on version conflict, validation failure, hook failure, or disk failure (after rolling back).
    pub fn apply_toml_with_hook<F>(
        &mut self,
        expected_version: ConfigVersion,
        proposed_toml: &str,
        hot_apply_hook: F,
    ) -> Result<TransactionOutcome, IpcError>
    where
        F: FnOnce(&Config, &[ConfigFieldDiff]) -> Result<(), String>,
    {
        self.verify_version(expected_version)?;
        let merged_raw =
            merge_preserving_unknown(&self.current.raw_toml, proposed_toml, &self.known_roots)?;
        let candidate = parse_and_validate_config(&merged_raw)?;
        self.commit_candidate(merged_raw, candidate, None, hot_apply_hook)
    }

    /// # Errors
    /// Returns `IpcError` on version conflict, invalid rule, hook failure, or persistence failure.
    pub fn upsert_rule_with_hook<F>(
        &mut self,
        expected_version: ConfigVersion,
        rule: AccelerationRule,
        hot_apply_hook: F,
    ) -> Result<TransactionOutcome, IpcError>
    where
        F: FnOnce(&Config, &[ConfigFieldDiff]) -> Result<(), String>,
    {
        self.verify_version(expected_version)?;
        let mut next_rules = self.current.config.rules.clone();
        if let Some(existing) = next_rules.iter_mut().find(|r| r.id == rule.id) {
            *existing = rule;
        } else {
            next_rules.push(rule);
        }
        self.apply_rules_mutation(next_rules, hot_apply_hook)
    }

    /// # Errors
    /// Returns `IpcError` on version conflict, missing rule, or persistence failure.
    pub fn delete_rule_with_hook<F>(
        &mut self,
        expected_version: ConfigVersion,
        id: RuleId,
        hot_apply_hook: F,
    ) -> Result<TransactionOutcome, IpcError>
    where
        F: FnOnce(&Config, &[ConfigFieldDiff]) -> Result<(), String>,
    {
        self.verify_version(expected_version)?;
        let before = self.current.config.rules.len();
        let next_rules: Vec<_> = self
            .current
            .config
            .rules
            .iter()
            .filter(|r| r.id != id)
            .cloned()
            .collect();
        if next_rules.len() == before {
            return Err(IpcError::ValidationFailed {
                field: "rules".into(),
                reason: format!("rule id {id} not found"),
            });
        }
        self.apply_rules_mutation(next_rules, hot_apply_hook)
    }

    /// # Errors
    /// Returns `IpcError` on version conflict, mismatched rule IDs, or persistence failure.
    pub fn reorder_rules_with_hook<F>(
        &mut self,
        expected_version: ConfigVersion,
        ordered_ids: &[RuleId],
        hot_apply_hook: F,
    ) -> Result<TransactionOutcome, IpcError>
    where
        F: FnOnce(&Config, &[ConfigFieldDiff]) -> Result<(), String>,
    {
        self.verify_version(expected_version)?;
        if ordered_ids.len() != self.current.config.rules.len() {
            return Err(IpcError::ValidationFailed {
                field: "rules".into(),
                reason: "reordered rule count does not match current rule count".into(),
            });
        }
        let by_id: BTreeMap<RuleId, AccelerationRule> = self
            .current
            .config
            .rules
            .iter()
            .cloned()
            .map(|r| (r.id, r))
            .collect();
        let mut next_rules = Vec::with_capacity(ordered_ids.len());
        let mut seen = BTreeSet::new();
        for id in ordered_ids {
            if !seen.insert(*id) {
                return Err(IpcError::ValidationFailed {
                    field: "rules".into(),
                    reason: format!("duplicate rule id {id} in reorder list"),
                });
            }
            let Some(rule) = by_id.get(id) else {
                return Err(IpcError::ValidationFailed {
                    field: "rules".into(),
                    reason: format!("unknown rule id {id} in reorder list"),
                });
            };
            next_rules.push(rule.clone());
        }
        self.apply_rules_mutation(next_rules, hot_apply_hook)
    }

    /// # Errors
    /// Returns `IpcError` if resetting to default fails validation, hook, or persistence.
    pub fn reset_default_with_hook<F>(
        &mut self,
        expected_version: ConfigVersion,
        hot_apply_hook: F,
    ) -> Result<TransactionOutcome, IpcError>
    where
        F: FnOnce(&Config, &[ConfigFieldDiff]) -> Result<(), String>,
    {
        self.verify_version(expected_version)?;
        let default_cfg = Config::default();
        let raw = toml::to_string_pretty(&default_cfg)
            .map_err(|e| IpcError::Serialization(e.to_string()))?;
        self.commit_candidate(raw, default_cfg, Some("default".into()), hot_apply_hook)
    }

    /// # Errors
    /// Returns `IpcError` if reading the profile directory fails.
    pub fn list_profiles(&self) -> Result<Vec<String>, IpcError> {
        let mut names = BTreeSet::new();
        names.insert(self.current.active_profile_name.clone());
        if self.profiles_dir.is_dir() {
            let entries =
                fs::read_dir(&self.profiles_dir).map_err(|e| IpcError::Io(e.to_string()))?;
            for entry in entries {
                let entry = entry.map_err(|e| IpcError::Io(e.to_string()))?;
                let path = entry.path();
                if path.extension().and_then(|s| s.to_str()) == Some("toml")
                    && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
                {
                    names.insert(stem.to_owned());
                }
            }
        }
        Ok(names.into_iter().collect())
    }

    /// # Errors
    /// Returns `IpcError` if the profile name is unsafe, TOML is invalid, or write fails.
    pub fn save_named_profile(&self, name: &str, toml_content: &str) -> Result<(), IpcError> {
        validate_profile_name(name)?;
        let _validated = parse_and_validate_config(toml_content)?;
        fs::create_dir_all(&self.profiles_dir).map_err(|e| IpcError::Io(e.to_string()))?;
        let target = self.profiles_dir.join(format!("{name}.toml"));
        atomic_write_toml(&target, toml_content)
    }

    /// # Errors
    /// Returns `IpcError` if attempting to delete the currently active profile or if deletion fails.
    pub fn delete_named_profile(&self, name: &str) -> Result<(), IpcError> {
        validate_profile_name(name)?;
        if name == self.current.active_profile_name {
            return Err(IpcError::ValidationFailed {
                field: "profile".into(),
                reason:
                    "cannot delete the currently active profile; switch to another profile first"
                        .into(),
            });
        }
        let target = self.profiles_dir.join(format!("{name}.toml"));
        if target.exists() {
            fs::remove_file(target).map_err(|e| IpcError::Io(e.to_string()))?;
        }
        Ok(())
    }

    /// # Errors
    /// Returns `IpcError` if the target profile does not exist, is invalid, or applying fails.
    pub fn switch_named_profile_with_hook<F>(
        &mut self,
        name: &str,
        hot_apply_hook: F,
    ) -> Result<TransactionOutcome, IpcError>
    where
        F: FnOnce(&Config, &[ConfigFieldDiff]) -> Result<(), String>,
    {
        validate_profile_name(name)?;
        let target = self.profiles_dir.join(format!("{name}.toml"));
        let raw = fs::read_to_string(&target).map_err(|e| {
            IpcError::Io(format!(
                "unable to load profile '{name}' ({}): {e}",
                target.display()
            ))
        })?;
        let candidate = parse_and_validate_config(&raw)?;
        self.commit_candidate(raw, candidate, Some(name.to_owned()), hot_apply_hook)
    }

    fn apply_rules_mutation<F>(
        &mut self,
        next_rules: Vec<AccelerationRule>,
        hot_apply_hook: F,
    ) -> Result<TransactionOutcome, IpcError>
    where
        F: FnOnce(&Config, &[ConfigFieldDiff]) -> Result<(), String>,
    {
        let mut table: toml::Table = if self.current.raw_toml.trim().is_empty() {
            toml::Table::new()
        } else {
            toml::from_str(&self.current.raw_toml)
                .map_err(|e| IpcError::Serialization(e.to_string()))?
        };
        let rules_val = toml::Value::try_from(&next_rules)
            .map_err(|e| IpcError::Serialization(e.to_string()))?;
        table.insert("rules".into(), rules_val);
        let merged_raw =
            toml::to_string_pretty(&table).map_err(|e| IpcError::Serialization(e.to_string()))?;
        let candidate = parse_and_validate_config(&merged_raw)?;
        self.commit_candidate(merged_raw, candidate, None, hot_apply_hook)
    }

    fn commit_candidate<F>(
        &mut self,
        merged_raw: String,
        candidate: Config,
        profile_override: Option<String>,
        hot_apply_hook: F,
    ) -> Result<TransactionOutcome, IpcError>
    where
        F: FnOnce(&Config, &[ConfigFieldDiff]) -> Result<(), String>,
    {
        let diffs = compute_diffs(&self.current.config, &candidate, &self.schemas)?;
        if diffs.is_empty() && profile_override.is_none() && merged_raw == self.current.raw_toml {
            return Ok(TransactionOutcome {
                snapshot: self.current.clone(),
                diffs,
                hot_reloaded: Vec::new(),
                pending_restart: Vec::new(),
            });
        }
        let mut hot_reloaded = Vec::new();
        let mut pending_restart = Vec::new();
        for d in &diffs {
            match d.effect {
                ApplyEffect::HotReload => hot_reloaded.push(d.path.clone()),
                ApplyEffect::RestartRequired
                | ApplyEffect::HardwareUnsupported
                | ApplyEffect::ReadOnly => pending_restart.push(d.path.clone()),
            }
        }

        // Snapshot backup for automatic rollback on hook or disk failure (Spec 5.1)
        let backup_snapshot = self.current.clone();
        let backup_pending = self.pending_restart_fields.clone();

        if let Err(reason) = hot_apply_hook(&candidate, &diffs) {
            self.current = backup_snapshot;
            self.pending_restart_fields = backup_pending;
            return Err(IpcError::ValidationFailed {
                field: "hot_reload".into(),
                reason,
            });
        }

        if let Err(disk_err) = atomic_write_toml(&self.path, &merged_raw) {
            self.current = backup_snapshot;
            self.pending_restart_fields = backup_pending;
            return Err(disk_err);
        }

        for p in &pending_restart {
            if !self.pending_restart_fields.contains(p) {
                self.pending_restart_fields.push(p.clone());
            }
        }

        let next_snapshot = ConfigSnapshot {
            version: ConfigVersion(self.current.version.0.saturating_add(1)),
            active_profile_name: profile_override
                .unwrap_or_else(|| self.current.active_profile_name.clone()),
            raw_toml: merged_raw,
            config: candidate,
        };
        self.current = next_snapshot.clone();
        Ok(TransactionOutcome {
            snapshot: next_snapshot,
            diffs,
            hot_reloaded,
            pending_restart,
        })
    }
}

fn validate_profile_name(name: &str) -> Result<(), IpcError> {
    let trimmed = name.trim();
    let valid = !trimmed.is_empty()
        && trimmed.len() <= 64
        && trimmed
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | ' '));
    if !valid {
        return Err(IpcError::ValidationFailed {
            field: "profile".into(),
            reason: "profile name must be 1..=64 alphanumeric, space, '-' or '_' characters".into(),
        });
    }
    Ok(())
}

fn collect_known_roots(schemas: &[ConfigFieldMeta]) -> BTreeSet<String> {
    let mut roots: BTreeSet<String> = [
        "schema_version",
        "active_profile",
        "update_manifest_url",
        "rules",
        "backend",
        "inbound",
        "gateway",
        "nics",
        "numa",
        "xdp",
        "runtime",
        "pacer",
        "telemetry",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    for s in schemas {
        let root = s.path.split('.').next().unwrap_or(s.path.as_str());
        roots.insert(root.to_owned());
    }
    roots
}

fn merge_preserving_unknown(
    current_raw: &str,
    proposed_raw: &str,
    known_roots: &BTreeSet<String>,
) -> Result<String, IpcError> {
    let current_table: toml::Table = if current_raw.trim().is_empty() {
        toml::Table::new()
    } else {
        toml::from_str(current_raw).map_err(|e| IpcError::Serialization(e.to_string()))?
    };
    let mut proposed_table: toml::Table =
        toml::from_str(proposed_raw).map_err(|e| IpcError::Serialization(e.to_string()))?;

    for (key, val) in current_table {
        if !known_roots.contains(&key) && !proposed_table.contains_key(&key) {
            proposed_table.insert(key, val);
        } else if let (Some(toml::Value::Table(prop_sub)), toml::Value::Table(curr_sub)) =
            (proposed_table.get_mut(&key), val)
        {
            for (sub_k, sub_v) in curr_sub {
                let full_path = format!("{key}.{sub_k}");
                let is_known_sub = builtin_field_schemas().iter().any(|s| s.path == full_path);
                if !is_known_sub && !prop_sub.contains_key(&sub_k) {
                    prop_sub.insert(sub_k, sub_v);
                }
            }
        }
    }

    toml::to_string_pretty(&proposed_table).map_err(|e| IpcError::Serialization(e.to_string()))
}

fn parse_and_validate_config(raw_toml: &str) -> Result<Config, IpcError> {
    let cfg: Config = toml::from_str(raw_toml).map_err(|e| IpcError::ValidationFailed {
        field: "toml".into(),
        reason: e.to_string(),
    })?;
    cfg.validate().map_err(|e| IpcError::ValidationFailed {
        field: "config".into(),
        reason: e.to_string(),
    })?;
    Ok(cfg)
}

fn compute_diffs(
    old_cfg: &Config,
    new_cfg: &Config,
    schemas: &[ConfigFieldMeta],
) -> Result<Vec<ConfigFieldDiff>, IpcError> {
    let old_val =
        serde_json::to_value(old_cfg).map_err(|e| IpcError::Serialization(e.to_string()))?;
    let new_val =
        serde_json::to_value(new_cfg).map_err(|e| IpcError::Serialization(e.to_string()))?;

    let mut diffs = Vec::new();
    if old_val.get("rules") != new_val.get("rules") {
        diffs.push(ConfigFieldDiff {
            path: "rules".into(),
            old_value: format!("{} rules", old_cfg.rules.len()),
            new_value: format!("{} rules", new_cfg.rules.len()),
            effect: ApplyEffect::HotReload,
        });
    }
    if old_cfg.active_profile != new_cfg.active_profile {
        diffs.push(ConfigFieldDiff {
            path: "active_profile".into(),
            old_value: old_cfg.active_profile.label_en().into(),
            new_value: new_cfg.active_profile.label_en().into(),
            effect: ApplyEffect::HotReload,
        });
    }
    for meta in schemas {
        let old_leaf = lookup_json_path(&old_val, &meta.path);
        let new_leaf = lookup_json_path(&new_val, &meta.path);
        if old_leaf != new_leaf {
            diffs.push(ConfigFieldDiff {
                path: meta.path.clone(),
                old_value: old_leaf.map_or_else(|| "none".into(), serde_json::Value::to_string),
                new_value: new_leaf.map_or_else(|| "none".into(), serde_json::Value::to_string),
                effect: meta.effect,
            });
        }
    }
    Ok(diffs)
}

fn lookup_json_path<'a>(
    root: &'a serde_json::Value,
    dotted_path: &str,
) -> Option<&'a serde_json::Value> {
    let mut cur = root;
    for seg in dotted_path.split('.') {
        cur = cur.get(seg)?;
    }
    Some(cur)
}

fn atomic_write_toml(path: &Path, content: &str) -> Result<(), IpcError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| IpcError::Io(e.to_string()))?;
    }
    let filename = path
        .file_name()
        .ok_or_else(|| IpcError::Io("target config filename missing".into()))?
        .to_string_lossy();
    let lock_path = path.with_file_name(format!(".{filename}.lock"));
    let lock_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(lock_path)
        .map_err(|e| IpcError::Io(e.to_string()))?;
    lock_file
        .lock()
        .map_err(|e| IpcError::Io(format!("config file lock failed: {e}")))?;

    let temp_path = path.with_file_name(format!(".{filename}.{}.tmp", std::process::id()));
    let write_res = (|| -> Result<(), IpcError> {
        let mut tmp = File::create(&temp_path).map_err(|e| IpcError::Io(e.to_string()))?;
        tmp.write_all(content.as_bytes())
            .map_err(|e| IpcError::Io(e.to_string()))?;
        tmp.sync_all().map_err(|e| IpcError::Io(e.to_string()))?;
        drop(tmp);
        fs::rename(&temp_path, path).map_err(|e| IpcError::Io(e.to_string()))
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    write_res
}
