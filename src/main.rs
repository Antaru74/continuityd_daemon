//! continuityd: perlindungan memory.low untuk app yang baru dipakai.
//! Menunggu event perpindahan activity dari logcat (tanpa polling).

use std::collections::VecDeque;
use std::fs;
use std::io::{self, BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread::sleep;
use std::time::Duration;

const CGROOT: &str = "/sys/fs/cgroup";
const CONF: &str = "/data/adb/app_continuity.conf";
const STATUS: &str = "/data/adb/app_continuity.status";
const MB: u64 = 1024 * 1024;

struct Config {
    enabled: bool,
    budget_mb: u64,
    keep: usize,
    ignore: String,
}

impl Config {
    fn load() -> Self {
        let mut c = Config {
            enabled: true,
            budget_mb: 256,
            keep: 4,
            ignore: "com.android.systemui,com.android.launcher3,com.google.android.apps.nexuslauncher".into(),
        };
        for line in fs::read_to_string(CONF).unwrap_or_default().lines() {
            let Some((k, v)) = line.split_once('=') else { continue };
            let v = v.trim();
            match k.trim() {
                "enabled" => c.enabled = v != "0",
                "budget_mb" => c.budget_mb = v.parse().unwrap_or(256),
                "keep" => c.keep = v.parse().unwrap_or(4),
                "ignore" => c.ignore = v.to_string(),
                _ => {}
            }
        }
        c.budget_mb = c.budget_mb.clamp(16, 1024) / 16 * 16;
        c.keep = c.keep.clamp(1, 8);
        c
    }

    fn ignored(&self, pkg: &str) -> bool {
        self.ignore.split(',').any(|p| p.trim() == pkg)
    }
}

/// "[0,com.app/.Main,..]" atau "[User=0,Component Name=com.app/.Main,..]"
fn parse_event(line: &str) -> Option<(u32, &str)> {
    let mut fields = line.trim().strip_prefix('[')?.split(',');
    let user: u32 = fields.next()?.rsplit('=').next()?.parse().ok()?;
    let pkg = fields.next()?.rsplit('=').next()?.split('/').next()?;
    Some((user, pkg))
}

fn app_id(pkg: &str) -> Option<u32> {
    let list = fs::read_to_string("/data/system/packages.list").ok()?;
    list.lines().find_map(|line| {
        let mut f = line.split_whitespace();
        if f.next()? != pkg {
            return None;
        }
        f.next()?.parse().ok()
    })
}

fn uid_dir(uid: u32) -> Option<PathBuf> {
    [format!("{CGROOT}/apps/uid_{uid}"), format!("{CGROOT}/uid_{uid}")]
        .into_iter()
        .map(PathBuf::from)
        .find(|d| d.join("memory.low").exists())
}

/// true kalau uid punya proses sistem persisten (oom_score_adj negatif)
fn persistent(dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(dir) else { return false };
    entries.flatten().any(|e| {
        let name = e.file_name();
        let Some(pid) = name.to_str().and_then(|n| n.strip_prefix("pid_")) else { return false };
        fs::read_to_string(format!("/proc/{pid}/oom_score_adj"))
            .ok()
            .and_then(|s| s.trim().parse::<i32>().ok())
            .is_some_and(|adj| adj < 0)
    })
}

fn set_low(dir: &Path, bytes: u64) -> io::Result<()> {
    fs::write(dir.join("memory.low"), bytes.to_string())
}

/// Kembalikan memory.low semua app ke 0 (bawaan)
fn reset() {
    for parent in [format!("{CGROOT}/apps"), CGROOT.to_string()] {
        let Ok(entries) = fs::read_dir(&parent) else { continue };
        for e in entries.flatten() {
            if e.file_name().to_string_lossy().starts_with("uid_") {
                let _ = set_low(&e.path(), 0);
            }
        }
    }
    let _ = set_low(&Path::new(CGROOT).join("apps"), 0);
}

fn ram_mb() -> u64 {
    fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|s| s.split_whitespace().nth(1)?.parse::<u64>().ok())
        .map_or(4096, |kb| kb / 1024)
}

/// Bagi anggaran rata ke `keep` app terbaru yang masih hidup
fn apply(cfg: &Config, recent: &VecDeque<(String, u32)>, applied: &mut Vec<PathBuf>) -> (String, String) {
    let budget = cfg.budget_mb.min(ram_mb() / 8);
    let live: Vec<(&str, PathBuf)> = recent
        .iter()
        .filter_map(|(pkg, uid)| Some((pkg.as_str(), uid_dir(*uid)?)))
        .filter(|(_, dir)| !persistent(dir))
        .take(cfg.keep)
        .collect();

    for old in applied.drain(..) {
        if !live.iter().any(|(_, d)| *d == old) {
            let _ = set_low(&old, 0);
        }
    }

    let parent = Path::new(CGROOT).join("apps");
    if live.is_empty() {
        let _ = set_low(&parent, 0);
        return ("[Waiting] menunggu perpindahan app".into(), String::new());
    }

    let count = live.len() as u64;
    let share = budget * MB / count;
    let mut error = None;
    // induk diisi dulu: perlindungan anak dibatasi nilai induknya
    if parent.join("memory.low").exists() {
        error = set_low(&parent, share * count).err();
    }
    let mut detail = String::new();
    for (pkg, dir) in &live {
        match set_low(dir, share) {
            Ok(()) => {
                applied.push(dir.clone());
                detail += &format!("{pkg}: {} MB\n", share / MB);
            }
            Err(e) => error = Some(e),
        }
    }

    let line = match error {
        Some(e) => format!("[Error] gagal menulis memory.low: {e}"),
        None if budget < cfg.budget_mb => {
            format!("[Limited] {} app, {budget} MB (dibatasi 1/8 RAM)", applied.len())
        }
        None => format!("[Active] {} app, anggaran {budget} MB", applied.len()),
    };
    (line, detail)
}

/// Status ke file, dan ke deskripsi module supaya terlihat di manager
fn report(moddir: &Path, line: &str, detail: &str) {
    let _ = fs::write(STATUS, format!("{line}\n{detail}"));
    let prop = moddir.join("module.prop");
    if let Ok(old) = fs::read_to_string(&prop) {
        let new: String = old
            .lines()
            .map(|l| {
                if l.starts_with("description=") {
                    format!("description={line}\n")
                } else {
                    format!("{l}\n")
                }
            })
            .collect();
        if new != old {
            let _ = fs::write(&prop, new);
        }
    }
}

fn handle(moddir: &Path, user: u32, pkg: &str, recent: &mut VecDeque<(String, u32)>, applied: &mut Vec<PathBuf>) {
    let cfg = Config::load(); // dibaca tiap event: perubahan berlaku tanpa reboot
    if !cfg.enabled || moddir.join("disable").exists() || moddir.join("remove").exists() {
        if !applied.is_empty() {
            reset();
            applied.clear();
        }
        report(moddir, "[Disabled] dimatikan", "");
        return;
    }
    if !cfg.ignored(pkg) {
        // uid sistem (< 10000) dilewati
        if let Some(id) = app_id(pkg).filter(|id| *id >= 10_000) {
            let uid = user * 100_000 + id;
            recent.retain(|(_, u)| *u != uid);
            recent.push_front((pkg.to_string(), uid));
            recent.truncate(16);
        }
    }
    let (line, detail) = apply(&cfg, recent, applied);
    report(moddir, &line, &detail);
}

fn main() {
    let arg = std::env::args().nth(1).unwrap_or_default();
    if arg == "reset" {
        reset();
        return;
    }
    let moddir = PathBuf::from(if arg.is_empty() { "/data/adb/modules/app_continuity" } else { arg.as_str() });

    let controllers = fs::read_to_string(format!("{CGROOT}/cgroup.controllers")).unwrap_or_default();
    if !controllers.split_whitespace().any(|c| c == "memory") {
        report(&moddir, "[Unavailable] cgroup v2 memory tidak tersedia", "");
        return;
    }
    reset();
    report(&moddir, "[Waiting] menunggu perpindahan app", "");

    let mut recent: VecDeque<(String, u32)> = VecDeque::new();
    let mut applied = Vec::new();
    loop {
        let child = Command::new("/system/bin/logcat")
            .args(["-b", "events", "-v", "raw", "-T", "1", "-s", "wm_set_resumed_activity"])
            .stdout(Stdio::piped())
            .spawn();
        match child {
            Ok(mut child) => {
                if let Some(out) = child.stdout.take() {
                    // tidur di sini sampai ada event
                    for line in BufReader::new(out).lines().map_while(Result::ok) {
                        let Some((user, pkg)) = parse_event(&line) else { continue };
                        handle(&moddir, user, pkg, &mut recent, &mut applied);
                    }
                }
                let _ = child.kill();
                let _ = child.wait();
                report(&moddir, "[Error] logcat berhenti, mencoba lagi", "");
            }
            Err(e) => report(&moddir, &format!("[Error] logcat gagal dijalankan: {e}"), ""),
        }
        sleep(Duration::from_secs(10));
    }
}
