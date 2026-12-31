use serde::{Deserialize, Serialize};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesktopTarget {
    ClaudeDesktop,
    GrokBuildCursor,
    ChatGptCodexDesktop,
    DevinDesktopWindsurf,
    Goose,
}

impl DesktopTarget {
    pub fn display_name(&self) -> &'static str {
        match self {
            Self::ClaudeDesktop => "Claude Desktop",
            Self::GrokBuildCursor => "Grok Build (Cursor)",
            Self::ChatGptCodexDesktop => "ChatGPT / Codex Desktop",
            Self::DevinDesktopWindsurf => "Devin Desktop (Windsurf)",
            Self::Goose => "Goose",
        }
    }

    pub fn slug(&self) -> &'static str {
        match self {
            Self::ClaudeDesktop => "claude_desktop",
            Self::GrokBuildCursor => "grok_build_cursor",
            Self::ChatGptCodexDesktop => "chatgpt_codex_desktop",
            Self::DevinDesktopWindsurf => "devin_desktop_windsurf",
            Self::Goose => "goose",
        }
    }

    pub fn all() -> &'static [DesktopTarget] {
        &[
            Self::ClaudeDesktop,
            Self::GrokBuildCursor,
            Self::ChatGptCodexDesktop,
            Self::DevinDesktopWindsurf,
            Self::Goose,
        ]
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredTarget {
    pub target: DesktopTarget,
    pub display_name: String,
    pub root_path: PathBuf,
    pub asar_archives: Vec<PathBuf>,
    pub native_binaries: Vec<PathBuf>,
    pub mcp_configs: Vec<PathBuf>,
    pub executable_candidates: Vec<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveryResult {
    pub platform: String,
    pub targets: Vec<DiscoveredTarget>,
    pub extension_dirs: Vec<PathBuf>,
    pub workspace_mcp_configs: Vec<PathBuf>,
}

/// Read-only cross-platform auto-discovery for supported AI desktop clients and extension dirs.
pub fn auto_discover() -> DiscoveryResult {
    let home = home_dir();
    let local_app_data = env::var_os("LOCALAPPDATA").map(PathBuf::from);
    let cwd = env::current_dir().ok();
    auto_discover_with_roots(home.as_deref(), local_app_data.as_deref(), cwd.as_deref())
}

/// Deterministic discovery entry point accepting explicit home/AppData/cwd roots (ideal for tests).
pub fn auto_discover_with_roots(
    home: Option<&Path>,
    local_app_data: Option<&Path>,
    cwd: Option<&Path>,
) -> DiscoveryResult {
    let mut targets = Vec::new();

    for &target in DesktopTarget::all() {
        for candidate in candidate_install_paths(target, home, local_app_data) {
            if candidate.exists() {
                targets.push(inspect_target_root(target, &candidate));
            }
        }
    }

    let mut extension_dirs = Vec::new();
    if let Some(h) = home {
        for rel in [
            ".cursor/extensions",
            ".grok-build/extensions",
            ".vscode/extensions",
        ] {
            let p = h.join(rel);
            if p.is_dir() {
                extension_dirs.push(p);
            }
        }
    }

    let mut workspace_mcp_configs = Vec::new();
    if let Some(dir) = cwd {
        for rel in [".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json"] {
            let p = dir.join(rel);
            if p.is_file() {
                workspace_mcp_configs.push(p);
            }
        }
    }
    if let Some(h) = home {
        for rel in [
            "Library/Application Support/Claude/claude_desktop_config.json",
            ".config/Claude/claude_desktop_config.json",
            ".cursor/mcp.json",
            ".codeium/windsurf/mcp_config.json",
            ".config/goose/config.yaml",
        ] {
            let p = h.join(rel);
            if p.is_file() {
                workspace_mcp_configs.push(p);
            }
        }
    }
    if let Some(lad) = local_app_data {
        if let Some(roaming) = lad.parent().map(|p| p.join("Roaming")) {
            let p = roaming.join("Claude").join("claude_desktop_config.json");
            if p.is_file() {
                workspace_mcp_configs.push(p);
            }
        }
    }

    DiscoveryResult {
        platform: std::env::consts::OS.to_string(),
        targets,
        extension_dirs,
        workspace_mcp_configs,
    }
}

/// Inspect an arbitrary directory or bundle path in read-only mode.
pub fn inspect_target_root(target: DesktopTarget, root: &Path) -> DiscoveredTarget {
    let mut asar_archives = Vec::new();
    let mut native_binaries = Vec::new();
    let mut mcp_configs = Vec::new();
    let mut executable_candidates = Vec::new();

    if root.is_file() {
        classify_file(
            root,
            &mut asar_archives,
            &mut native_binaries,
            &mut mcp_configs,
            &mut executable_candidates,
        );
    } else if root.is_dir() {
        for entry in WalkDir::new(root)
            .max_depth(6)
            .follow_links(false)
            .into_iter()
            .filter_map(Result::ok)
        {
            if entry.file_type().is_file() {
                classify_file(
                    entry.path(),
                    &mut asar_archives,
                    &mut native_binaries,
                    &mut mcp_configs,
                    &mut executable_candidates,
                );
            }
        }
    }

    asar_archives.sort();
    native_binaries.sort();
    mcp_configs.sort();
    executable_candidates.sort();

    DiscoveredTarget {
        target,
        display_name: target.display_name().to_string(),
        root_path: root.to_path_buf(),
        asar_archives,
        native_binaries,
        mcp_configs,
        executable_candidates,
    }
}

fn classify_file(
    path: &Path,
    asar_archives: &mut Vec<PathBuf>,
    native_binaries: &mut Vec<PathBuf>,
    mcp_configs: &mut Vec<PathBuf>,
    executable_candidates: &mut Vec<PathBuf>,
) {
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    if file_name.ends_with(".asar") {
        asar_archives.push(path.to_path_buf());
        return;
    }

    if file_name.ends_with(".node")
        || file_name.ends_with(".dylib")
        || file_name.ends_with(".dll")
        || file_name.ends_with(".so")
    {
        native_binaries.push(path.to_path_buf());
        return;
    }

    if file_name == ".mcp.json"
        || file_name == "mcp.json"
        || file_name == "mcp_config.json"
        || file_name == "claude_desktop_config.json"
    {
        mcp_configs.push(path.to_path_buf());
        return;
    }

    if file_name.ends_with(".exe")
        || path
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|s| s.to_str())
            .map(|s| s.eq_ignore_ascii_case("MacOS"))
            .unwrap_or(false)
        || matches!(
            file_name.as_str(),
            "claude" | "cursor" | "grok-build" | "chatgpt" | "codex" | "windsurf" | "devin" | "goose" | "electron"
        )
    {
        executable_candidates.push(path.to_path_buf());
    }
}

/// Generate candidate installation roots for a target across macOS, Windows (incl. AppX/MSIX), and Linux.
pub fn candidate_install_paths(
    target: DesktopTarget,
    home: Option<&Path>,
    local_app_data: Option<&Path>,
) -> Vec<PathBuf> {
    let mut paths = Vec::new();

    let (mac_apps, win_dirs, win_msix_prefixes, linux_dirs): (
        &[&str],
        &[&str],
        &[&str],
        &[&str],
    ) = match target {
        DesktopTarget::ClaudeDesktop => (
            &["Claude.app"],
            &["AnthropicClaude", "Programs/claude"],
            &["Claude_"],
            &["/opt/Claude", "/usr/lib/claude-desktop"],
        ),
        DesktopTarget::GrokBuildCursor => (
            &["Cursor.app", "Grok Build.app"],
            &["Programs/cursor", "Programs/grok-build"],
            &["Cursor_", "GrokBuild_"],
            &["/opt/cursor", "/opt/grok-build", "/usr/lib/cursor"],
        ),
        DesktopTarget::ChatGptCodexDesktop => (
            &["ChatGPT.app", "Codex.app"],
            &["Programs/ChatGPT", "Programs/Codex"],
            &["OpenAI.ChatGPT-Desktop_", "OpenAI.Codex_"],
            &["/opt/chatgpt", "/opt/codex", "/usr/lib/chatgpt"],
        ),
        DesktopTarget::DevinDesktopWindsurf => (
            &["Windsurf.app", "Devin.app"],
            &["Programs/Windsurf", "Programs/Devin"],
            &["Windsurf_", "Devin_"],
            &["/opt/windsurf", "/opt/devin", "/usr/lib/windsurf"],
        ),
        DesktopTarget::Goose => (
            &["Goose.app"],
            &["Programs/Goose", "Block/Goose"],
            &["Goose_"],
            &["/opt/goose", "/usr/lib/goose"],
        ),
    };

    // macOS /Applications & ~/Applications
    for app in mac_apps {
        paths.push(PathBuf::from("/Applications").join(app).join("Contents/Resources"));
        paths.push(PathBuf::from("/Applications").join(app).join("Contents/MacOS"));
        if let Some(h) = home {
            paths.push(h.join("Applications").join(app).join("Contents/Resources"));
        }
    }

    // Windows %LocalAppData% + AppX/MSIX virtualized LocalCache\Local
    if let Some(lad) = local_app_data {
        for dir in win_dirs {
            paths.push(lad.join(dir));
        }
        let packages = lad.join("Packages");
        if let Ok(read_dir) = fs::read_dir(&packages) {
            for entry in read_dir.flatten() {
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if win_msix_prefixes.iter().any(|p| name_str.starts_with(p)) {
                    paths.push(entry.path().join("LocalCache").join("Local"));
                }
            }
        }
    }

    // Linux /opt, /usr/lib, ~/.local
    for dir in linux_dirs {
        paths.push(PathBuf::from(dir));
    }
    if let Some(h) = home {
        let slug = target.slug();
        paths.push(h.join(".local/share").join(slug));
        paths.push(h.join(".local/opt").join(slug));
    }

    paths
}

fn home_dir() -> Option<PathBuf> {
    env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}
