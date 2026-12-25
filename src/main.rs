//! continuityd: perlindungan memory.low untuk app yang baru dipakai.
//! App di layar dibaca dari cgroup kernel tiap 2 detik; tidak butuh logd.

use std::collections::VecDeque;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::thread::sleep;
use std::time::Duration;

const CGROOT: &str = "/sys/fs/cgroup";
const CONF: &str = "/data/adb/app_continuity.conf";
const STATUS: &str = "/data/adb/app_continuity.status";
const MB: u64 = 1024 * 1024;
const POLL: Duration = Duration::from_secs(2);
const TOP: [&str; 2] = ["/dev/cpuset/top-app/cgroup.procs", "/dev/cpuctl/top-app/cgroup.procs"];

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

/// App yang sedang di layar: anggota grup top-app dengan oom_score_adj 0
fn top_apps() -> Vec<(String, u32)> {
    let procs = fs::read_to_string(TOP[0])
        .or_else(|_| fs::read_to_string(TOP[1]))
        .unwrap_or_default();
    let mut apps: Vec<(String, u32)> = procs
        .lines()
        .filter_map(|pid| {
            let dir = format!("/proc/{pid}");
            let adj = fs::read_to_string(format!("{dir}/oom_score_adj")).ok()?;
            if adj.trim() != "0" {
                return None; // keyboard, SystemUI, dll.
            }
            let uid = fs::metadata(&dir).ok()?.uid();
            // hanya uid aplikasi: uid sistem dan renderer terisolasi (99xxx) dilewati
            if !(10_000..20_000).contains(&(uid % 100_000)) {
                return None;
            }
            let cmd = fs::read_to_string(format!("{dir}/cmdline")).ok()?;
            let pkg = cmd.split(|c: char| c == '\0' || c == ':').next()?.to_string();
            Some((pkg, uid))
        })
        .collect();
    apps.sort_by_key(|a| a.1);
    apps.dedup_by_key(|a| a.1);
    apps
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

fn update(
    moddir: &Path,
    on: bool,
    cfg: &Config,
    top: Vec<(String, u32)>,
    recent: &mut VecDeque<(String, u32)>,
    applied: &mut Vec<PathBuf>,
) {
    if !on {
        if !applied.is_empty() {
            reset();
            applied.clear();
        }
        report(moddir, "[Disabled] dimatikan", "");
        return;
    }
    for (pkg, uid) in top {
        if !cfg.ignored(&pkg) {
            recent.retain(|(_, u)| *u != uid);
            recent.push_front((pkg, uid));
        }
    }
    recent.truncate(16);
    let (line, detail) = apply(cfg, recent, applied);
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
    if !TOP.iter().any(|p| Path::new(p).exists()) {
        report(&moddir, "[Unavailable] grup top-app tidak ada", "");
        return;
    }
    reset();
    report(&moddir, "[Waiting] menunggu perpindahan app", "");

    let mut recent: VecDeque<(String, u32)> = VecDeque::new();
    let mut applied = Vec::new();
    let mut seen = String::new();
    loop {
        let cfg = Config::load();
        let on = cfg.enabled && !moddir.join("disable").exists() && !moddir.join("remove").exists();
        let top = top_apps();
        // hanya menulis kalau app di layar atau pengaturan berubah
        let now = format!("{on} {} {} {} {top:?}", cfg.budget_mb, cfg.keep, cfg.ignore);
        if now != seen {
            seen = now;
            update(&moddir, on, &cfg, top, &mut recent, &mut applied);
        }
        sleep(POLL); // tidak membangunkan HP yang sedang suspend
    }
}
