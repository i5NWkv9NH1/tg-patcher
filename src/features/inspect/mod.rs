// * 诊断模式：探测版本、体积、去广告特征码命中状态与 ARM64 交叉引用地址
use console::style;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

use crate::features::clean::{calculate_dir_size, format_size};
use crate::features::macho::{scan_arm64_string_xrefs, verify_adblock_signatures};

pub fn run_inspect() {
    run_inspect_at(&PathBuf::from("/Applications/Telegram.app"));
}

pub fn run_inspect_at(app_path: &std::path::Path) {
    if !app_path.exists() {
        eprintln!(
            "{}",
            style(format!("未在系统中检测到 {}", app_path.display()))
                .red()
                .bold()
        );
        return;
    }
    println!(
        "{}",
        style("==========================================================").dim()
    );
    println!(
        "{}",
        style("Telegram macOS 客户端结构与 ARM64 交叉引用诊断报告")
            .cyan()
            .bold()
    );
    println!(
        "{}",
        style("----------------------------------------------------------").dim()
    );

    let plist_path = app_path.join("Contents/Info.plist");
    let read_plist_key = |key: &str| -> String {
        Command::new("/usr/libexec/PlistBuddy")
            .arg("-c")
            .arg(format!("Print :{key}"))
            .arg(&plist_path)
            .output()
            .ok()
            .and_then(|o| {
                if o.status.success() {
                    Some(String::from_utf8_lossy(&o.stdout).trim().to_string())
                } else {
                    None
                }
            })
            .unwrap_or_else(|| "未知".to_string())
    };
    let version = read_plist_key("CFBundleShortVersionString");
    let build = read_plist_key("CFBundleVersion");
    let feed = read_plist_key("SUFeedURL");
    println!(
        "客户端版本: {} (Build {})",
        style(&version).green().bold(),
        build
    );
    println!("更新订阅源: {}", style(&feed).dim());
    println!(
        "当前总体积: {}",
        style(format_size(calculate_dir_size(app_path))).yellow()
    );
    println!();

    println!("{}", style("包内核心目录占用:").yellow().bold());
    let subdirs = [
        ("Contents/MacOS", app_path.join("Contents/MacOS")),
        ("Contents/Frameworks", app_path.join("Contents/Frameworks")),
        ("Contents/Helpers", app_path.join("Contents/Helpers")),
        (
            "Contents/XPCServices",
            app_path.join("Contents/XPCServices"),
        ),
        ("Contents/PlugIns", app_path.join("Contents/PlugIns")),
        ("Contents/Resources", app_path.join("Contents/Resources")),
    ];
    for (label, dir) in &subdirs {
        if dir.exists() {
            println!(
                "  - {:<24} {}",
                label,
                style(format_size(calculate_dir_size(dir))).dim()
            );
        }
    }
    println!();

    let main_bin = app_path.join("Contents/MacOS/Telegram");
    let bytes = match fs::read(&main_bin) {
        Ok(b) => b,
        Err(e) => {
            println!("读取主二进制失败: {e}");
            return;
        }
    };

    // * 13.3.0 起 TelegramCore 迁入 SharedCore.framework，优先合并扫描主程序与 SharedCore
    let shared_core_bin = app_path.join("Contents/Frameworks/SharedCore.framework/SharedCore");
    let mut scan_targets: Vec<(&str, Vec<u8>)> = vec![("Telegram", bytes)];
    if shared_core_bin.exists()
        && let Ok(sc_bytes) = fs::read(&shared_core_bin)
    {
        scan_targets.push(("SharedCore", sc_bytes));
    }

    // * 检查去广告指令特征码是否在当前版本全部生效
    println!("{}", style("去广告 ARM64 特征码命中验证:").yellow().bold());
    let mut merged: Vec<(&'static str, Vec<(String, u64)>)> = vec![
        ("关卡1: 本地5分钟缓存广告分支 (b.le -> NOP)", Vec::new()),
        ("关卡2: 广告数组长度读取 (mov x27/x22, #0)", Vec::new()),
        ("关卡3: 网络拉取广告激活分支 (tbz -> NOP)", Vec::new()),
    ];
    for (target_name, target_bytes) in &scan_targets {
        match verify_adblock_signatures(target_bytes) {
            Ok(spots) => {
                for (i, s) in spots.into_iter().enumerate() {
                    if let Some(slot) = merged.get_mut(i) {
                        for va in s.matched_vas {
                            slot.1.push(((*target_name).to_string(), va));
                        }
                    }
                }
            }
            Err(e) => println!("  校验异常 ({target_name}): {e}"),
        }
    }
    for (name, hits) in &merged {
        if hits.len() == 1 {
            let (target_name, va) = &hits[0];
            println!(
                "  [命中] {} -> {} ({})",
                name,
                style(format!("0x{va:x}")).green().bold(),
                style(target_name).dim()
            );
        } else if hits.is_empty() {
            println!("  [失效] {} -> 未匹配到特征指令", style(name).red().bold());
        } else {
            let list: Vec<String> = hits.iter().map(|(t, v)| format!("{t}:0x{v:x}")).collect();
            println!(
                "  [多处命中] {} -> {}",
                style(name).yellow().bold(),
                list.join(", ")
            );
        }
    }
    println!();

    println!(
        "{}",
        style("ARM64 特征字符串交叉引用 (XREF) 自动定位结果:")
            .yellow()
            .bold()
    );
    let needles = [
        "AdMessages.swift",
        "ApplyMaxReadIndexInteractively.swift",
        "SynchronizePeerReadState.swift",
        "TypingDraftStop.swift",
        "CopyProtection.swift",
        "Cons_updateDeleteMessages",
        "Cons_updateDeleteChannelMessages",
        "Cons_updateReadHistoryInbox",
    ];
    let mut any_xref = false;
    for (target_name, target_bytes) in &scan_targets {
        match scan_arm64_string_xrefs(target_bytes, &needles) {
            Ok(matches) => {
                for m in matches {
                    any_xref = true;
                    let func_str = m
                        .func_start_va
                        .map(|v| format!("0x{v:x}"))
                        .unwrap_or_else(|| "未知".to_string());
                    println!(
                        "  • 锚点: {} ({})",
                        style(&m.needle).green().bold(),
                        style(target_name).dim()
                    );
                    println!(
                        "    字符串 VA: 0x{:x} | 引用指令 PC: 0x{:x} | 所属函数入口: {}",
                        m.string_va,
                        m.xref_insn_va,
                        style(func_str).cyan()
                    );
                    println!(
                        "    函数头 4 条指令: {:08x} {:08x} {:08x} {:08x}",
                        m.prologue_insns[0],
                        m.prologue_insns[1],
                        m.prologue_insns[2],
                        m.prologue_insns[3]
                    );
                }
            }
            Err(e) => println!("  扫描异常 ({target_name}): {e}"),
        }
    }
    if !any_xref {
        println!("  (未扫描到直接 ADRP+ADD 交叉引用)");
    }
    println!(
        "{}",
        style("==========================================================").dim()
    );
}
