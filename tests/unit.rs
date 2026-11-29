// * tg-patcher 单元测试集合

use clap::Parser;
use tempfile::tempdir;
use tg_patcher::CliArgs;
use tg_patcher::features::clean::{format_size, prune_locales, remove_bloatware};
use tg_patcher::features::macho::{
    CPU_TYPE_ARM64, InjectResult, LC_SEGMENT_64, MH_MAGIC_64, MachoError, inject_slice,
    scan_arm64_string_xrefs, verify_adblock_signatures,
};
use tg_patcher::features::patch::PATCH_DYLIB_BYTES;

fn create_mock_macho_64() -> Vec<u8> {
    let mut buf = vec![0u8; 4096];
    buf[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
    buf[4..8].copy_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
    buf[8..12].copy_from_slice(&0x02u32.to_le_bytes());
    buf[12..16].copy_from_slice(&0x02u32.to_le_bytes());
    buf
}

#[test]
fn test_inject_and_idempotency() {
    let mut macho = create_mock_macho_64();
    let target = "@rpath/libtg_patch.dylib";

    let res1 = inject_slice(&mut macho, 0, target).expect("首次注入应成功");
    assert_eq!(res1, InjectResult::Injected);

    let res2 = inject_slice(&mut macho, 0, target).expect("重复注入应幂等跳过");
    assert_eq!(res2, InjectResult::AlreadyPresent);
}

#[test]
fn test_header_padding_security_guard() {
    let mut macho = create_mock_macho_64();
    macho[40] = 0xFF;
    let res = inject_slice(&mut macho, 0, "@rpath/libtg_patch.dylib");
    assert!(matches!(res, Err(MachoError::HeaderPaddingNotZero)));
}

#[test]
fn test_prune_locales_keeps_chinese_and_english() {
    let tmp = tempdir().unwrap();
    let res_dir = tmp.path().join("Contents/Resources");
    std::fs::create_dir_all(res_dir.join("fr.lproj")).unwrap();
    std::fs::create_dir_all(res_dir.join("ru.lproj")).unwrap();
    std::fs::create_dir_all(res_dir.join("en.lproj")).unwrap();
    std::fs::create_dir_all(res_dir.join("zh-Hans.lproj")).unwrap();

    let pruned = prune_locales(tmp.path()).unwrap();
    assert_eq!(pruned.len(), 2);
    assert!(res_dir.join("en.lproj").exists());
    assert!(res_dir.join("zh-Hans.lproj").exists());
    assert!(!res_dir.join("fr.lproj").exists());
}

#[test]
fn test_embedded_dylib_valid_macho() {
    assert!(PATCH_DYLIB_BYTES.len() > 64);
    let magic = u32::from_le_bytes(PATCH_DYLIB_BYTES[0..4].try_into().unwrap());
    assert_eq!(magic, MH_MAGIC_64);
}

#[test]
fn test_cli_flags() {
    let args = CliArgs::parse_from(["tg-patcher", "-y", "--no-thin"]);
    let opts = args.to_patch_options();
    assert!(opts.core_patch);
    assert!(opts.prune_locales);
    assert!(!opts.thin_arm64);
    assert_eq!(format_size(1048576), "1.0 MB");
}

#[test]
fn test_xref_scanner_empty_macho() {
    let macho = create_mock_macho_64();
    let matches = scan_arm64_string_xrefs(&macho, &["CopyProtection.swift"]).unwrap();
    assert!(matches.is_empty());
}

fn create_mock_macho_with_text(words: &[u32]) -> Vec<u8> {
    let text_off = 4096usize;
    let text_size = words.len() * 4;
    let mut buf = vec![0u8; text_off + text_size];
    buf[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
    buf[4..8].copy_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
    buf[16..20].copy_from_slice(&1u32.to_le_bytes());
    buf[20..24].copy_from_slice(&152u32.to_le_bytes());

    let seg = 32usize;
    buf[seg..seg + 4].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
    buf[seg + 4..seg + 8].copy_from_slice(&152u32.to_le_bytes());
    buf[seg + 8..seg + 15].copy_from_slice(b"__TEXT\0");
    buf[seg + 24..seg + 32].copy_from_slice(&0u64.to_le_bytes());
    buf[seg + 32..seg + 40].copy_from_slice(&((text_off + text_size) as u64).to_le_bytes());
    buf[seg + 40..seg + 48].copy_from_slice(&0u64.to_le_bytes());
    buf[seg + 48..seg + 56].copy_from_slice(&((text_off + text_size) as u64).to_le_bytes());
    buf[seg + 64..seg + 68].copy_from_slice(&1u32.to_le_bytes());

    let sec = seg + 72;
    buf[sec..sec + 7].copy_from_slice(b"__text\0");
    buf[sec + 32..sec + 40].copy_from_slice(&(text_off as u64).to_le_bytes());
    buf[sec + 40..sec + 48].copy_from_slice(&(text_size as u64).to_le_bytes());
    buf[sec + 48..sec + 52].copy_from_slice(&(text_off as u32).to_le_bytes());

    for (i, &w) in words.iter().enumerate() {
        let pos = text_off + i * 4;
        buf[pos..pos + 4].copy_from_slice(&w.to_le_bytes());
    }
    buf
}

#[test]
fn test_verify_adblock_signatures_13_3_sharedcore_patterns() {
    let words = [
        // * 关卡 1
        0x1e780108, 0x7104b108, 0x540008e6, 0x6b1b011f, 0x540002cd,
        // * 关卡 2 (13.3.0 SharedCore 内联模式)
        0xf9400b56, 0xd102f3a8, 0xb8100119, 0xd10323a8, 0xf810011a, 0xb4003396,
        // * 关卡 3
        0x39420288, 0x36000128, 0xa9487bfd,
    ];
    let macho = create_mock_macho_with_text(&words);
    let report = verify_adblock_signatures(&macho).unwrap();
    assert_eq!(report[0].matched_vas, vec![0x1010]);
    assert_eq!(report[1].matched_vas, vec![0x1014]);
    assert_eq!(report[2].matched_vas, vec![0x1030]);
}

#[test]
fn test_remove_bloatware_sparkle2_and_deep_locales() {
    let tmp = tempdir().unwrap();
    let app = tmp.path();
    let sparkle_b = app.join("Contents/Frameworks/Sparkle.framework/Versions/B");
    std::fs::create_dir_all(sparkle_b.join("Updater.app")).unwrap();
    std::fs::create_dir_all(sparkle_b.join("Resources/fr.lproj")).unwrap();
    std::fs::create_dir_all(sparkle_b.join("Resources/en.lproj")).unwrap();
    std::fs::write(sparkle_b.join("Autoupdate"), b"bin").unwrap();

    let removed = remove_bloatware(app).unwrap();
    assert!(removed.contains(&"Autoupdate".to_string()));
    assert!(removed.contains(&"Updater.app".to_string()));
    assert!(!sparkle_b.join("Autoupdate").exists());
    assert!(!sparkle_b.join("Updater.app").exists());

    let pruned = prune_locales(app).unwrap();
    assert_eq!(pruned, vec!["fr.lproj".to_string()]);
    assert!(sparkle_b.join("Resources/en.lproj").exists());
}
