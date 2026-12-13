//! Input discovery and loading.
//!
//! Paths given on the command line may be files or directories. Each file is sniffed and routed
//! to the matching loader; files that are none of the supported kinds (READMEs, `values.yaml`,
//! waiver files...) are skipped silently.

pub mod aws;
pub mod kubernetes;
pub mod terraform;

use std::fmt;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use serde::Serialize;

use crate::model::{Inventory, Resource};
use crate::util::sha256_hex;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum InputKind {
    TerraformPlan,
    Kubernetes,
    AwsPosture,
}

impl fmt::Display for InputKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            InputKind::TerraformPlan => "terraform-plan",
            InputKind::Kubernetes => "kubernetes",
            InputKind::AwsPosture => "aws-posture",
        })
    }
}

/// A loaded input file, recorded for the evidence report.
#[derive(Debug, Clone, Serialize)]
pub struct InputFile {
    pub path: String,
    pub kind: InputKind,
    pub sha256: String,
    pub resources: usize,
}

/// Result of loading every input.
#[derive(Debug, Default)]
pub struct Loaded {
    pub inventory: Inventory,
    pub inputs: Vec<InputFile>,
    pub warnings: Vec<String>,
}

impl Loaded {
    /// Digest over all inputs (sorted by path), used to identify exactly what was scanned.
    pub fn input_hash(&self) -> String {
        let mut entries: Vec<String> = self
            .inputs
            .iter()
            .map(|i| format!("{}\0{}\n", i.path, i.sha256))
            .collect();
        entries.sort();
        sha256_hex(entries.concat().as_bytes())
    }

    fn push(&mut self, path: &Path, kind: InputKind, bytes: &[u8], resources: Vec<Resource>) {
        self.inputs.push(InputFile {
            path: display_path(path),
            kind,
            sha256: sha256_hex(bytes),
            resources: resources.len(),
        });
        self.inventory.extend(resources);
    }
}

/// Load every supported file under `paths`.
pub fn load_paths(paths: &[PathBuf]) -> anyhow::Result<Loaded> {
    let mut loaded = Loaded::default();
    for path in paths {
        if !path.exists() {
            bail!("input path {} does not exist", path.display());
        }
        let mut files = Vec::new();
        collect_files(path, &mut files)?;
        files.sort();
        for file in files {
            load_file(&file, None, &mut loaded)?;
        }
    }
    Ok(loaded)
}

/// Load a single file, optionally forcing its kind instead of sniffing.
pub fn load_file(path: &Path, kind: Option<InputKind>, loaded: &mut Loaded) -> anyhow::Result<()> {
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let text = String::from_utf8_lossy(&bytes);
    let Some(kind) = kind.or_else(|| sniff(path, &text)) else {
        return Ok(());
    };
    let shown = display_path(path);
    let resources = match kind {
        InputKind::TerraformPlan => terraform::load(&text, &shown)
            .with_context(|| format!("loading Terraform plan {shown}"))?,
        InputKind::Kubernetes => kubernetes::load(&text, &shown)
            .with_context(|| format!("loading Kubernetes manifests {shown}"))?,
        InputKind::AwsPosture => {
            let posture = aws::FixturePosture::parse(&text)
                .with_context(|| format!("loading AWS posture fixture {shown}"))?;
            let collected = aws::collect(&posture, &shown)?;
            loaded.warnings.extend(collected.warnings);
            collected.resources
        }
    };
    loaded.push(path, kind, &bytes, resources);
    Ok(())
}

fn collect_files(path: &Path, out: &mut Vec<PathBuf>) -> anyhow::Result<()> {
    if path.is_file() {
        out.push(path.to_path_buf());
        return Ok(());
    }
    for entry in std::fs::read_dir(path).with_context(|| format!("listing {}", path.display()))? {
        let p = entry?.path();
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name.starts_with('.') || name == "target" || name == "node_modules" {
            continue;
        }
        if p.is_dir() {
            collect_files(&p, out)?;
        } else if matches!(
            p.extension().and_then(|e| e.to_str()),
            Some("json" | "yaml" | "yml")
        ) {
            out.push(p);
        }
    }
    Ok(())
}

/// Decide what kind of input a file is from its content.
pub fn sniff(path: &Path, text: &str) -> Option<InputKind> {
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
    match ext {
        "json" => {
            let v: serde_json::Value = serde_json::from_str(text).ok()?;
            let obj = v.as_object()?;
            if obj.contains_key("resource_changes") || obj.contains_key("planned_values") {
                Some(InputKind::TerraformPlan)
            } else if obj.keys().any(|k| aws::is_operation_key(k)) {
                Some(InputKind::AwsPosture)
            } else if obj.get("kind").and_then(|k| k.as_str()).is_some()
                && obj.contains_key("apiVersion")
            {
                Some(InputKind::Kubernetes)
            } else {
                None
            }
        }
        "yaml" | "yml" => kubernetes::looks_like_manifests(text).then_some(InputKind::Kubernetes),
        _ => None,
    }
}

fn display_path(path: &Path) -> String {
    let s = path.to_string_lossy();
    s.strip_prefix("./").unwrap_or(&s).to_string()
}
