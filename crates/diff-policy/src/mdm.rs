use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;
use unpack_core::sha256_hex;

#[derive(Debug, Error)]
pub enum MdmError {
    #[error("I/O error writing MDM lock artifacts: {0}")]
    Io(#[from] std::io::Error),
    #[error("unknown MDM target \"{0}\" (supported: claude_desktop, grok_build_cursor, chatgpt_codex_desktop, devin_desktop_windsurf, goose)")]
    UnknownTarget(String),
    #[error("invalid min_version semver \"{0}\": {1}")]
    InvalidVersion(String, String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MdmTargetSpec {
    pub slug: String,
    pub display_name: String,
    pub macos_bundle_id: String,
    pub windows_registry_path: String,
    pub linux_policy_dir: String,
    pub default_allowed_domains: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MdmLockBundle {
    pub target: MdmTargetSpec,
    pub min_version: String,
    pub allowed_domains: Vec<String>,
    pub macos_mobileconfig: String,
    pub windows_reg: String,
    pub linux_managed_settings_json: String,
    pub deployment_manifest_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WrittenMdmFiles {
    pub macos_mobileconfig_path: PathBuf,
    pub windows_reg_path: PathBuf,
    pub linux_managed_settings_path: PathBuf,
    pub deployment_manifest_path: PathBuf,
}

pub fn resolve_mdm_target(target: &str) -> Result<MdmTargetSpec, MdmError> {
    match target.to_ascii_lowercase().as_str() {
        "claude_desktop" | "claude" => Ok(MdmTargetSpec {
            slug: "claude_desktop".to_string(),
            display_name: "Claude Desktop".to_string(),
            macos_bundle_id: "com.anthropic.claudefordesktop".to_string(),
            windows_registry_path: r"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Anthropic\ClaudeDesktop"
                .to_string(),
            linux_policy_dir: "/etc/aegis-gate/policies/claude-desktop".to_string(),
            default_allowed_domains: vec!["claude.ai".to_string(), "api.anthropic.com".to_string()],
        }),
        "grok_build_cursor" | "cursor" | "grok_build" => Ok(MdmTargetSpec {
            slug: "grok_build_cursor".to_string(),
            display_name: "Grok Build (Cursor)".to_string(),
            macos_bundle_id: "com.todesktop.230313mzl4w4u92".to_string(),
            windows_registry_path: r"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Cursor\GrokBuild"
                .to_string(),
            linux_policy_dir: "/etc/aegis-gate/policies/grok-build-cursor".to_string(),
            default_allowed_domains: vec!["api2.cursor.sh".to_string(), "api.x.ai".to_string()],
        }),
        "chatgpt_codex_desktop" | "chatgpt" | "codex" => Ok(MdmTargetSpec {
            slug: "chatgpt_codex_desktop".to_string(),
            display_name: "ChatGPT / Codex Desktop".to_string(),
            macos_bundle_id: "com.openai.chat".to_string(),
            windows_registry_path: r"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\OpenAI\ChatGPTDesktop"
                .to_string(),
            linux_policy_dir: "/etc/aegis-gate/policies/chatgpt-codex".to_string(),
            default_allowed_domains: vec![
                "chatgpt.com".to_string(),
                "api.openai.com".to_string(),
            ],
        }),
        "devin_desktop_windsurf" | "windsurf" | "devin" => Ok(MdmTargetSpec {
            slug: "devin_desktop_windsurf".to_string(),
            display_name: "Devin Desktop (Windsurf)".to_string(),
            macos_bundle_id: "com.exafunction.windsurf".to_string(),
            windows_registry_path: r"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Cognition\Windsurf"
                .to_string(),
            linux_policy_dir: "/etc/aegis-gate/policies/devin-windsurf".to_string(),
            default_allowed_domains: vec![
                "windsurf.com".to_string(),
                "api.codeium.com".to_string(),
            ],
        }),
        "goose" => Ok(MdmTargetSpec {
            slug: "goose".to_string(),
            display_name: "Goose".to_string(),
            macos_bundle_id: "com.electron.goose".to_string(),
            windows_registry_path: r"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Block\Goose".to_string(),
            linux_policy_dir: "/etc/aegis-gate/policies/goose".to_string(),
            default_allowed_domains: vec!["block.xyz".to_string()],
        }),
        _ => Err(MdmError::UnknownTarget(target.to_string())),
    }
}

/// Generate macOS `.mobileconfig`, Windows `.reg`, Linux `managed-settings.json`, and
/// Jamf/Intune/FleetDM `mdm-manifest.json` with SHA-256 checksums.
pub fn generate_mdm_locks(
    target: &str,
    min_version: &str,
    allowed_domains_override: Option<&[String]>,
) -> Result<MdmLockBundle, MdmError> {
    semver::Version::parse(min_version)
        .map_err(|e| MdmError::InvalidVersion(min_version.to_string(), e.to_string()))?;

    let spec = resolve_mdm_target(target)?;
    let domains = match allowed_domains_override {
        Some(list) if !list.is_empty() => list.to_vec(),
        _ => spec.default_allowed_domains.clone(),
    };

    let macos_mobileconfig = build_macos_mobileconfig(&spec, min_version, &domains);
    let windows_reg = build_windows_reg(&spec, min_version, &domains);
    let linux_managed_settings_json = build_linux_managed_settings(&spec, min_version, &domains);

    let manifest = serde_json::json!({
        "schemaVersion": "1.0",
        "generator": "aegis-gate",
        "target": spec.slug,
        "displayName": spec.display_name,
        "minAllowedVersion": min_version,
        "allowedDomains": domains,
        "artifacts": {
            "macosMobileconfig": {
                "filename": format!("{}-lock.mobileconfig", spec.slug),
                "sha256": sha256_hex(macos_mobileconfig.as_bytes()),
                "deployment": "Jamf Pro / Kandji / FleetDM Configuration Profile (System Scope)"
            },
            "windowsReg": {
                "filename": format!("{}-lock.reg", spec.slug),
                "sha256": sha256_hex(windows_reg.as_bytes()),
                "deployment": "Microsoft Intune Remediation Script / Active Directory GPO"
            },
            "linuxManagedSettings": {
                "filename": "managed-settings.json",
                "sha256": sha256_hex(linux_managed_settings_json.as_bytes()),
                "deployment": format!("Install read-only (0644 root:root) into {}", spec.linux_policy_dir)
            }
        }
    });
    let deployment_manifest_json =
        serde_json::to_string_pretty(&manifest).expect("manifest JSON serialization cannot fail")
            + "\n";

    Ok(MdmLockBundle {
        target: spec,
        min_version: min_version.to_string(),
        allowed_domains: domains,
        macos_mobileconfig,
        windows_reg,
        linux_managed_settings_json,
        deployment_manifest_json,
    })
}

/// Write all MDM lock files and deployment manifest into `out_dir`.
pub fn write_mdm_locks(
    bundle: &MdmLockBundle,
    out_dir: &Path,
) -> Result<WrittenMdmFiles, MdmError> {
    fs::create_dir_all(out_dir)?;

    let macos_path = out_dir.join(format!("{}-lock.mobileconfig", bundle.target.slug));
    let windows_path = out_dir.join(format!("{}-lock.reg", bundle.target.slug));
    let linux_path = out_dir.join("managed-settings.json");
    let manifest_path = out_dir.join("mdm-manifest.json");

    fs::write(&macos_path, &bundle.macos_mobileconfig)?;
    fs::write(&windows_path, &bundle.windows_reg)?;
    fs::write(&linux_path, &bundle.linux_managed_settings_json)?;
    fs::write(&manifest_path, &bundle.deployment_manifest_json)?;

    Ok(WrittenMdmFiles {
        macos_mobileconfig_path: macos_path,
        windows_reg_path: windows_path,
        linux_managed_settings_path: linux_path,
        deployment_manifest_path: manifest_path,
    })
}

fn build_macos_mobileconfig(spec: &MdmTargetSpec, min_version: &str, domains: &[String]) -> String {
    let profile_uuid = deterministic_uuid(&format!("profile:{}:{min_version}", spec.slug));
    let payload_uuid = deterministic_uuid(&format!("payload:{}:{min_version}", spec.slug));

    let mut domains_xml = String::new();
    for d in domains {
        domains_xml.push_str(&format!(
            "                <string>{}</string>\n",
            xml_escape(d)
        ));
    }

    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>PayloadContent</key>
    <array>
        <dict>
            <key>PayloadType</key>
            <string>{bundle_id}</string>
            <key>PayloadVersion</key>
            <integer>1</integer>
            <key>PayloadIdentifier</key>
            <string>io.aegisgate.mdm.{slug}.policy</string>
            <key>PayloadUUID</key>
            <string>{payload_uuid}</string>
            <key>PayloadDisplayName</key>
            <string>Aegis-Gate Update Lock ({display_name})</string>
            <key>disableAutoUpdates</key>
            <true/>
            <key>SUEnableAutomaticChecks</key>
            <false/>
            <key>SUAutomaticallyUpdate</key>
            <false/>
            <key>MinAllowedVersion</key>
            <string>{min_ver}</string>
            <key>AllowedDomains</key>
            <array>
{domains_xml}            </array>
        </dict>
    </array>
    <key>PayloadDisplayName</key>
    <string>Aegis-Gate Pre-Execution Update Lock - {display_name}</string>
    <key>PayloadIdentifier</key>
    <string>io.aegisgate.mdm.{slug}</string>
    <key>PayloadOrganization</key>
    <string>Aegis-Gate Security Governance</string>
    <key>PayloadRemovalDisallowed</key>
    <true/>
    <key>PayloadScope</key>
    <string>System</string>
    <key>PayloadType</key>
    <string>Configuration</string>
    <key>PayloadUUID</key>
    <string>{profile_uuid}</string>
    <key>PayloadVersion</key>
    <integer>1</integer>
</dict>
</plist>
"#,
        bundle_id = xml_escape(&spec.macos_bundle_id),
        slug = xml_escape(&spec.slug),
        payload_uuid = payload_uuid,
        display_name = xml_escape(&spec.display_name),
        min_ver = xml_escape(min_version),
        domains_xml = domains_xml,
        profile_uuid = profile_uuid,
    )
}

fn build_windows_reg(spec: &MdmTargetSpec, min_version: &str, domains: &[String]) -> String {
    let joined_domains = domains.join(",");
    format!(
        "Windows Registry Editor Version 5.00\r\n\r\n\
         ; Aegis-Gate Pre-Execution AI Desktop Update Lock ({display_name})\r\n\
         [{reg_path}]\r\n\
         \"disableAutoUpdates\"=dword:00000001\r\n\
         \"DisableAutoUpdates\"=dword:00000001\r\n\
         \"MinAllowedVersion\"=\"{min_ver}\"\r\n\
         \"AllowedDomains\"=\"{domains}\"\r\n\
         \"EnforcedBy\"=\"aegis-gate\"\r\n",
        display_name = spec.display_name,
        reg_path = spec.windows_registry_path,
        min_ver = reg_escape(min_version),
        domains = reg_escape(&joined_domains),
    )
}

fn build_linux_managed_settings(
    spec: &MdmTargetSpec,
    min_version: &str,
    domains: &[String],
) -> String {
    let doc = serde_json::json!({
        "schemaVersion": "1.0",
        "enforcedBy": "aegis-gate",
        "target": spec.slug,
        "displayName": spec.display_name,
        "disableAutoUpdates": true,
        "minAllowedVersion": min_version,
        "allowedDomains": domains,
        "policyDirectory": spec.linux_policy_dir
    });
    serde_json::to_string_pretty(&doc).expect("serializing managed-settings.json cannot fail") + "\n"
}

fn deterministic_uuid(seed: &str) -> String {
    let h = sha256_hex(seed.as_bytes());
    format!(
        "{}-{}-4{}-a{}-{}",
        &h[0..8],
        &h[8..12],
        &h[13..16],
        &h[17..20],
        &h[20..32]
    )
    .to_ascii_uppercase()
}

fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn reg_escape(input: &str) -> String {
    input.replace('\\', "\\\\").replace('"', "\\\"")
}
