// * 签名模块：支持本地固定证书与 Ad-hoc 重签名，覆盖 Frameworks / XPCServices / PlugIns
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::{debug, info, warn};
use walkdir::WalkDir;

// * 剔除带官方 TeamID 的 application-groups，防止 macOS TCC 跨团队拦截与闪退
const DEFAULT_TELEGRAM_ENTITLEMENTS: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "https://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.app-sandbox</key>
    <false/>
    <key>com.apple.security.device.audio-input</key>
    <true/>
    <key>com.apple.security.device.camera</key>
    <true/>
    <key>com.apple.security.personal-information.location</key>
    <true/>
</dict>
</plist>
"#;

pub fn extract_or_default_entitlements(_app_path: &Path) -> String {
    debug!("使用已剥离跨团队 Group Container 校验的干净权限表");
    DEFAULT_TELEGRAM_ENTITLEMENTS.to_string()
}

// ! 13.3.0 起 ImageDecodeService / MediaDecodeService 等 XPC 服务会自检 com.apple.security.app-sandbox，
// ! 重签时若丢失该权限会导致解码进程拒绝提供服务、头像与图片大面积空白
const DEFAULT_XPC_SANDBOX_ENTITLEMENTS: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "https://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.app-sandbox</key>
    <true/>
</dict>
</plist>
"#;

fn extract_item_entitlements_xml(path: &Path) -> Option<String> {
    let out = Command::new("/usr/bin/codesign")
        .arg("-d")
        .arg("--entitlements")
        .arg("-")
        .arg("--xml")
        .arg(path)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let xml = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if xml.contains("<dict>") || xml.contains("<dict/>") {
        Some(xml)
    } else {
        None
    }
}

// * 在 lipo 剥离架构破坏原始签名前，提前快照包内 XPCServices / PlugIns 等子组件权限表
pub fn snapshot_subbundle_entitlements(app_path: &Path) -> HashMap<PathBuf, String> {
    let mut map = HashMap::new();
    for subdir in [
        "Contents/XPCServices",
        "Contents/PlugIns",
        "Contents/Helpers",
    ] {
        let dir = app_path.join(subdir);
        if !dir.exists() {
            continue;
        }
        for entry in WalkDir::new(&dir)
            .min_depth(1)
            .into_iter()
            .filter_map(|e| e.ok())
        {
            if entry.path_is_symlink() {
                continue;
            }
            let p = entry.path();
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or_default();
            if (name.ends_with(".xpc") || name.ends_with(".appex") || name.ends_with(".app"))
                && let Some(xml) = extract_item_entitlements_xml(p)
            {
                map.insert(p.to_path_buf(), xml);
            }
        }
    }
    map
}

fn sign_single_item(
    path: &Path,
    identity: &str,
    identifier: Option<&str>,
    entitlements_file: Option<&Path>,
) -> bool {
    let mut cmd = Command::new("/usr/bin/codesign");
    cmd.arg("--force").arg("-s").arg(identity);
    if let Some(id) = identifier {
        cmd.arg("--identifier").arg(id);
    }
    if let Some(ent) = entitlements_file {
        cmd.arg("--entitlements").arg(ent);
    }
    cmd.arg(path);
    match cmd.output() {
        Ok(out) if out.status.success() => true,
        Ok(out) => {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            warn!("codesign 失败 ({}): {}", path.display(), err);
            false
        }
        Err(e) => {
            warn!("调用 codesign 失败 ({}): {e}", path.display());
            false
        }
    }
}

fn write_temp_entitlements(entitlements_xml: &str, tag: &str) -> Result<PathBuf, std::io::Error> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_ent = std::env::temp_dir().join(format!(
        "tg_patcher_{}_{}_{}.plist",
        tag,
        std::process::id(),
        ts
    ));
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp_ent)?;
    f.write_all(entitlements_xml.as_bytes())?;
    Ok(tmp_ent)
}

fn resign_subdir(
    dir: &Path,
    identity: &str,
    extensions: &[&str],
    entitlements_map: &HashMap<PathBuf, String>,
    default_xpc_fallback: bool,
) {
    if !dir.exists() {
        return;
    }
    for entry in WalkDir::new(dir)
        .min_depth(1)
        .contents_first(true)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        if entry.path_is_symlink() {
            continue;
        }
        let p = entry.path();
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or_default();
        if extensions.iter().any(|ext| name.ends_with(ext)) {
            let ent_xml = entitlements_map.get(p).map(String::as_str).or_else(|| {
                if default_xpc_fallback && name.ends_with(".xpc") {
                    Some(DEFAULT_XPC_SANDBOX_ENTITLEMENTS)
                } else {
                    None
                }
            });
            if let Some(xml) = ent_xml
                && let Ok(tmp_ent) = write_temp_entitlements(xml, "sub")
            {
                sign_single_item(p, identity, None, Some(&tmp_ent));
                let _ = fs::remove_file(&tmp_ent);
            } else {
                sign_single_item(p, identity, None, None);
            }
        }
    }
}

// * 由内向外重签名整个 Telegram.app（包含 Helpers / Frameworks / XPCServices / PlugIns）
pub fn resign_telegram_bundle(
    app_path: &Path,
    entitlements_xml: &str,
    sign_identity: &str,
) -> Result<(), std::io::Error> {
    let empty_map = HashMap::new();
    resign_telegram_bundle_with_sub_entitlements(
        app_path,
        entitlements_xml,
        sign_identity,
        &empty_map,
    )
}

pub fn resign_telegram_bundle_with_sub_entitlements(
    app_path: &Path,
    entitlements_xml: &str,
    sign_identity: &str,
    sub_entitlements: &HashMap<PathBuf, String>,
) -> Result<(), std::io::Error> {
    let _ = Command::new("/usr/bin/xattr")
        .arg("-cr")
        .arg(app_path)
        .output();

    resign_subdir(
        &app_path.join("Contents/Helpers"),
        sign_identity,
        &[".app", ".xpc"],
        sub_entitlements,
        false,
    );
    // * 对 Contents/Helpers 下无后缀的独立辅助可执行文件 (如 TelegramUpdateDelta) 单独重签
    let helpers_dir = app_path.join("Contents/Helpers");
    if helpers_dir.exists()
        && let Ok(entries) = fs::read_dir(&helpers_dir)
    {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file() && !p.is_symlink() {
                sign_single_item(&p, sign_identity, None, None);
            }
        }
    }
    // * 若使用 --no-bloat 保留了 Sparkle 2 的无后缀 Autoupdate，提前签名避免 framework 验签失败
    let sparkle2_autoupdate =
        app_path.join("Contents/Frameworks/Sparkle.framework/Versions/B/Autoupdate");
    if sparkle2_autoupdate.is_file() {
        sign_single_item(&sparkle2_autoupdate, sign_identity, None, None);
    }

    resign_subdir(
        &app_path.join("Contents/Frameworks"),
        sign_identity,
        &[".dylib", ".framework", ".xpc", ".app"],
        sub_entitlements,
        false,
    );
    resign_subdir(
        &app_path.join("Contents/XPCServices"),
        sign_identity,
        &[".dylib", ".framework", ".xpc", ".app"],
        sub_entitlements,
        true,
    );
    resign_subdir(
        &app_path.join("Contents/PlugIns"),
        sign_identity,
        &[".dylib", ".framework", ".appex"],
        sub_entitlements,
        false,
    );

    let tmp_ent = write_temp_entitlements(entitlements_xml, "ent")?;

    let ok = sign_single_item(
        app_path,
        sign_identity,
        Some("ru.keepcoder.Telegram"),
        Some(&tmp_ent),
    );
    let _ = fs::remove_file(&tmp_ent);

    if ok {
        info!(
            "已完成重签名 (签名身份: {}, Identifier: ru.keepcoder.Telegram)",
            sign_identity
        );
    } else {
        warn!("主程序重签名失败，请检查管理员权限或本地签名证书名称是否正确");
    }
    Ok(())
}
