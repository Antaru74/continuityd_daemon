//! antaru_boost: Continuity + Lipton (FrameGuard dan Predict) dalam satu thread.
//!
//! - Continuity: memory.low untuk app yang baru dipakai.
//! - FrameGuard: dorongan cpu.uclamp.min singkat saat app berganti atau CPU berebut,
//!   dibatasi jatah waktu (duty_percent) supaya tidak boost terus-menerus.
//! - Predict: mempelajari urutan app, lalu memuat berkas app berikutnya ke page cache
//!   saat sistem tenang.
//!
//! Tidur di poll(); bangun oleh PSI, inotify, atau tenggat. Layar mati = diam.
//!
//! Kunci antaru_boost.conf (bawaan):
//!   enabled=1 continuity=1 budget_mb=256 keep=4 ignore=...
//!   frameguard=1 target_percent=30 (10-60) hold_ms=600 (200-1500)
//!   launch_percent=50 (0-70, 0=mati) launch_ms=1000 (300-1500) duty_percent=20 (5-50)
//!   predict=1 readahead_mb=256 (16-512)

use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::{c_char, CString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::{Duration, Instant};

const CGROOT: &str = "/sys/fs/cgroup";
const CONF: &str = "/data/adb/antaru_boost.conf";
const STATUS: &str = "/data/adb/antaru_boost.status";
const MODEL: &str = "/data/adb/antaru_boost.model";
const MODEL_TMP: &str = "/data/adb/antaru_boost.model.tmp";
const FG_STATE: &str = "/dev/lipton_fg.state"; // tmpfs: bersih saat reboot
const MB: u64 = 1024 * 1024;

const MAX_PULSE: Duration = Duration::from_millis(1500);
const COOLDOWN: Duration = Duration::from_secs(1);
const CREDIT_MAX: Duration = Duration::from_secs(4); // tabungan boost
const CREDIT_MIN: Duration = Duration::from_millis(200);
const SCAN_GAP: Duration = Duration::from_millis(150);
const MEM_LINGER: Duration = Duration::from_millis(1600);
const IO_LINGER: Duration = Duration::from_millis(1200);
const CHUNK: u64 = 128 * 1024; // kernel membatasi satu panggilan fadvise
const STEP: u64 = 8 * MB;
const STEP_GAP: Duration = Duration::from_millis(40);
const REPEAT_GAP: Duration = Duration::from_secs(60);
const SAVE_GAP: Duration = Duration::from_secs(600);

const TOP: [&str; 2] = ["/dev/cpuset/top-app/cgroup.procs", "/dev/cpuctl/top-app/cgroup.procs"];
// ditulis Android setiap kali proses dipindah ke top-app
const SWITCH: [&str; 4] = [
    "/dev/cpuset/top-app/tasks",
    "/dev/cpuset/top-app/cgroup.procs",
    "/dev/cpuctl/top-app/tasks",
    "/dev/cpuctl/top-app/cgroup.procs",
];
// Urutan: cpu, mem some, mem full, io. NUL di akhir wajib.
const PSI: [(&str, &[u8]); 4] = [
    ("/proc/pressure/cpu", b"some 30000 500000\0"),
    ("/proc/pressure/memory", b"some 15000 500000\0"),
    ("/proc/pressure/memory", b"full 5000 500000\0"),
    ("/proc/pressure/io", b"some 25000 500000\0"),
];

// ------------------------------- FFI bionic ---------------------------------

const POLLIN: i16 = 0x1;
const POLLPRI: i16 = 0x2;
const POLLERR: i16 = 0x8;
const POLLNVAL: i16 = 0x20;
const O_NONBLOCK: i32 = 0o4000;
const O_CLOEXEC: i32 = 0o2000000;
const IN_MODIFY: u32 = 0x2;
const POSIX_FADV_WILLNEED: i32 = 3;

#[repr(C)]
#[derive(Clone, Copy)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

#[cfg(target_os = "android")]
type Nfds = u32;
#[cfg(not(target_os = "android"))]
type Nfds = std::ffi::c_ulong;

unsafe extern "C" {
    fn poll(fds: *mut PollFd, n: Nfds, timeout_ms: i32) -> i32;
    fn inotify_init1(flags: i32) -> i32;
    fn inotify_add_watch(fd: i32, path: *const c_char, mask: u32) -> i32;
    fn posix_fadvise64(fd: i32, offset: i64, len: i64, advice: i32) -> i32;
    fn signal(sig: i32, handler: extern "C" fn(i32)) -> usize;
}

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: i32) {
    STOP.store(true, Relaxed);
}

/// inotify: terbangun setiap ada proses yang menulis salah satu `paths`
fn watch_modify(paths: &[&str]) -> Option<File> {
    // SAFETY: flag valid; fd langsung dimiliki File
    let fd = unsafe { inotify_init1(O_NONBLOCK | O_CLOEXEC) };
    if fd < 0 {
        return None;
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let mut watched = false;
    for path in paths {
        let Ok(path) = CString::new(*path) else { continue };
        // SAFETY: path diakhiri NUL dan hidup selama pemanggilan
        watched |= unsafe { inotify_add_watch(fd, path.as_ptr(), IN_MODIFY) } >= 0;
    }
    watched.then_some(file)
}

fn drain(mut watch: &File) {
    let mut buf = [0u8; 512];
    while matches!(watch.read(&mut buf), Ok(1..)) {}
}

// ------------------------------- Pengaturan ---------------------------------

struct Config {
    enabled: bool,
    continuity: bool,
    budget_mb: u64,
    keep: usize,
    ignore: String,
    frameguard: bool,
    target_percent: u32,
    hold_ms: u64,
    launch_percent: u32,
    launch_ms: u64,
    duty_percent: u32,
    predict: bool,
    readahead_mb: u64,
}

fn set<T: std::str::FromStr>(slot: &mut T, v: &str) {
    if let Ok(x) = v.parse::<T>() {
        *slot = x;
    }
}

impl Config {
    fn load() -> Self {
        let mut c = Config {
            enabled: true,
            continuity: true,
            budget_mb: 256,
            keep: 4,
            ignore: "com.android.systemui,com.miui.home,com.mi.android.globallauncher,com.android.launcher3,com.google.android.apps.nexuslauncher".into(),
            frameguard: true,
            target_percent: 30,
            hold_ms: 600,
            launch_percent: 50,
            launch_ms: 1000,
            duty_percent: 20,
            predict: true,
            readahead_mb: 256,
        };
        // baris belakangan menimpa baris sebelumnya
        for line in fs::read_to_string(CONF).unwrap_or_default().lines() {
            let Some((k, v)) = line.split_once('=') else { continue };
            let v = v.trim();
            match k.trim() {
                "enabled" => c.enabled = v != "0",
                "continuity" => c.continuity = v != "0",
                "budget_mb" => set(&mut c.budget_mb, v),
                "keep" => set(&mut c.keep, v),
                "ignore" => c.ignore = v.to_string(),
                "frameguard" => c.frameguard = v != "0",
                "target_percent" => set(&mut c.target_percent, v),
                "hold_ms" => set(&mut c.hold_ms, v),
                "launch_percent" => set(&mut c.launch_percent, v),
                "launch_ms" => set(&mut c.launch_ms, v),
                "duty_percent" => set(&mut c.duty_percent, v),
                "predict" => c.predict = v != "0",
                "readahead_mb" => set(&mut c.readahead_mb, v),
                _ => {}
            }
        }
        c.budget_mb = c.budget_mb.clamp(16, 1024) / 16 * 16;
        c.keep = c.keep.clamp(1, 8);
        c.target_percent = c.target_percent.clamp(10, 60);
        c.hold_ms = c.hold_ms.clamp(200, 1500);
        c.launch_percent = c.launch_percent.min(70);
        c.launch_ms = c.launch_ms.clamp(300, 1500);
        c.duty_percent = c.duty_percent.clamp(5, 50);
        c.readahead_mb = c.readahead_mb.clamp(16, 512);
        c
    }

    fn ignored(&self, pkg: &str) -> bool {
        self.ignore.split(',').any(|p| p.trim() == pkg)
    }
}

// --------------------------------- Keadaan ----------------------------------

fn read_num(path: impl AsRef<Path>) -> Option<u64> {
    fs::read_to_string(path).ok()?.trim().parse().ok()
}

fn meminfo_mb(key: &str) -> u64 {
    fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|s| s.lines().find(|l| l.starts_with(key))?.split_whitespace().nth(1)?.parse::<u64>().ok())
        .map_or(4096, |kb| kb / 1024)
}

fn battery_low() -> bool {
    read_num("/sys/class/power_supply/battery/capacity").is_some_and(|c| c <= 20)
        && !fs::read_to_string("/sys/class/power_supply/battery/status")
            .unwrap_or_default()
            .starts_with("Charging")
}

struct Screen {
    node: Option<PathBuf>,
    trusted: bool,
}

impl Screen {
    fn find() -> Self {
        let node = fs::read_dir("/sys/class/backlight")
            .ok()
            .and_then(|dir| dir.flatten().map(|e| e.path().join("brightness")).find(|p| p.exists()))
            .or_else(|| {
                Some(PathBuf::from("/sys/class/leds/lcd-backlight/brightness")).filter(|p| p.exists())
            });
        Screen { node, trusted: false }
    }

    /// true kalau menyala atau tidak bisa dipastikan
    fn on(&mut self) -> bool {
        let Some(node) = &self.node else { return true };
        let Some(level) = read_num(node) else { return true };
        if level > 0 {
            self.trusted = true;
        }
        // nilai 0 baru dipercaya kalau node ini pernah melaporkan layar menyala
        level > 0 || !self.trusted
    }
}

// ------------------------------- FrameGuard ---------------------------------

/// "29.98" atau "max" -> perseratus persen (0..=10000)
fn parse_clamp(s: &str) -> Option<u32> {
    match s.lines().next()?.trim() {
        "max" => Some(10_000),
        v => v.parse::<f32>().ok().map(|p| (p * 100.0).round() as u32),
    }
}

fn format_clamp(v: u32) -> String {
    format!("{}.{:02}\n", v / 100, v % 100)
}

/// Catat nilai asli sebelum menimpa, supaya bisa dipulihkan kalau daemon mati
fn save_state(path: &str, target: u32, hal: u32) {
    let _ = fs::write(FG_STATE, format!("{path}\n{target}\n{hal}\n"));
}

/// Daemon mati saat pulsa aktif (mis. SIGKILL): kembalikan nilai sebelumnya
fn recover() {
    let Ok(state) = fs::read_to_string(FG_STATE) else { return };
    let mut lines = state.lines();
    if let Some(path) = lines.next() {
        let mut nums = lines.filter_map(|l| l.parse::<u32>().ok());
        if let (Some(target), Some(hal)) = (nums.next(), nums.next()) {
            if fs::read_to_string(path).ok().and_then(|s| parse_clamp(&s)) == Some(target) {
                let _ = fs::write(path, format_clamp(hal));
            }
        }
    }
    let _ = fs::remove_file(FG_STATE);
}

/// Satu cgroup CPU; fd dibuka sekali supaya jalur pulsa tidak mencari path lagi
struct Group {
    path: String,
    procs: String,
    clamp: File,
    watch: File,
}

impl Group {
    fn open(name: &str) -> Option<Self> {
        ["/dev/cpuctl", CGROOT].iter().find_map(|root| {
            let path = format!("{root}/{name}/cpu.uclamp.min");
            let clamp = OpenOptions::new().read(true).write(true).open(&path).ok()?;
            let watch = watch_modify(&[path.as_str()])?;
            Some(Group { procs: format!("{root}/{name}/cgroup.procs"), path, clamp, watch })
        })
    }

    fn busy(&self) -> bool {
        File::open(&self.procs).and_then(|mut f| f.read(&mut [0])).is_ok_and(|n| n > 0)
    }

    fn read(&self) -> Option<u32> {
        let mut buf = [0u8; 16];
        let n = self.clamp.read_at(&mut buf, 0).ok()?;
        parse_clamp(std::str::from_utf8(&buf[..n]).ok()?)
    }

    fn write(&self, value: u32) -> io::Result<()> {
        self.clamp.write_all_at(format_clamp(value).as_bytes(), 0)
    }
}

struct Pulse {
    group: usize,
    target: u32,
    hal: u32, // nilai terakhir milik platform; dipulihkan setelah pulsa
    start: Instant,
    end: Instant,
    cap: Instant,
}

struct FrameGuard {
    groups: Vec<Group>, // urut prioritas: top-app, foreground
    pulse: Option<Pulse>,
    cooldown: Instant,
    credit: Duration,
    refilled: Instant,
    duty: u32,
    pulses: u64,
    launches: u64,
    overrides: u64,
    boosted: Duration,
}

impl FrameGuard {
    fn new() -> Self {
        let now = Instant::now();
        FrameGuard {
            groups: Vec::new(),
            pulse: None,
            cooldown: now,
            credit: CREDIT_MAX,
            refilled: now,
            duty: 20,
            pulses: 0,
            launches: 0,
            overrides: 0,
            boosted: Duration::ZERO,
        }
    }

    /// Jatah boost terisi kembali sebesar duty% dari waktu yang lewat
    fn refill(&mut self, now: Instant) {
        let gain = now.saturating_duration_since(self.refilled) * self.duty / 100;
        self.credit = (self.credit + gain).min(CREDIT_MAX);
        self.refilled = now;
    }

    /// Mulai pulsa, atau kuatkan dan perpanjang yang sedang berjalan
    fn boost(&mut self, now: Instant, target: u32, hold: Duration) {
        if let Some(p) = &mut self.pulse {
            p.end = p.end.max((now + hold).min(p.cap));
            if target > p.target {
                p.target = target;
                self.enforce();
            }
            return;
        }
        self.refill(now);
        if now < self.cooldown || self.credit < CREDIT_MIN {
            return;
        }
        let Some(group) = self.groups.iter().position(Group::busy) else { return };
        let Some(hal) = self.groups[group].read() else { return };
        if hal >= target {
            return; // platform sudah memberi sebesar itu atau lebih
        }
        let cap = now + MAX_PULSE.min(self.credit);
        self.pulse = Some(Pulse { group, target, hal, start: now, end: (now + hold).min(cap), cap });
        self.pulses += 1;
        self.enforce();
    }

    /// Tulis target, lalu pastikan tidak ada yang menyelip di antaranya
    fn enforce(&mut self) {
        let Some(p) = &mut self.pulse else { return };
        let g = &self.groups[p.group];
        // maks. 3 putaran supaya tidak pernah berputar tanpa henti
        for _ in 0..3 {
            save_state(&g.path, p.target, p.hal);
            if g.write(p.target).is_err() {
                return;
            }
            drain(&g.watch); // event dari tulisan sendiri
            match g.read() {
                Some(cur) if cur != p.target => {
                    p.hal = cur;
                    if cur > p.target {
                        return;
                    }
                }
                _ => return,
            }
        }
    }

    /// Ada yang menulis saat pulsa aktif. Lebih rendah: rebut lagi.
    fn defend(&mut self) {
        let Some(p) = &mut self.pulse else { return };
        let g = &self.groups[p.group];
        drain(&g.watch);
        let Some(cur) = g.read() else { return };
        p.hal = cur;
        if cur < p.target {
            self.overrides += 1;
            self.enforce();
        } else {
            save_state(&g.path, p.target, cur);
        }
    }

    fn expire(&mut self, now: Instant) {
        let Some((end, cap)) = self.pulse.as_ref().map(|p| (p.end, p.cap)) else { return };
        if now >= end {
            if end >= cap {
                self.cooldown = now + COOLDOWN;
            }
            self.release();
        }
    }

    fn release(&mut self) {
        let Some(p) = self.pulse.take() else { return };
        let now = Instant::now();
        let used = now.saturating_duration_since(p.start);
        self.refill(now);
        self.credit = self.credit.saturating_sub(used);
        self.boosted += used;
        let g = &self.groups[p.group];
        // pulihkan hanya kalau nilainya masih tulisan kita
        if g.read() != Some(p.target) || g.write(p.hal).is_ok() {
            let _ = fs::remove_file(FG_STATE);
        }
    }
}

fn psi_open((path, trigger): (&str, &[u8])) -> Option<File> {
    let mut f = OpenOptions::new().read(true).write(true).custom_flags(O_NONBLOCK).open(path).ok()?;
    f.write_all(trigger).ok()?;
    Some(f)
}

// --------------------------------- Predict ----------------------------------

/// Berkas milik app yang dipetakan prosesnya (APK, odex, vdex, art, .so)
fn mapped_files(pid: &str) -> Vec<String> {
    let maps = fs::read_to_string(format!("/proc/{pid}/maps")).unwrap_or_default();
    let mut files: Vec<String> = maps
        .lines()
        .filter_map(|l| l.find("/data/").map(|i| &l[i..]))
        .filter(|p| p.starts_with("/data/app/") || p.starts_with("/data/dalvik-cache/"))
        .filter(|p| {
            [".apk", ".odex", ".vdex", ".art", ".so", ".dex", ".jar"].iter().any(|x| p.ends_with(*x))
        })
        .map(str::to_string)
        .collect();
    files.sort();
    files.dedup();
    // kode terkompilasi dulu, lalu APK, lalu pustaka native
    files.sort_by_key(|f| if f.ends_with(".so") { 2 } else if f.ends_with(".apk") { 1 } else { 0 });
    files.truncate(64);
    files
}

struct Predictor {
    next: HashMap<String, Vec<(String, u32)>>, // app -> penerus dan hitungannya
    files: HashMap<String, Vec<String>>,       // app -> berkas yang dipakainya
    scanned: HashSet<String>,
    done: HashMap<String, Instant>,
    queue: VecDeque<(File, u64, u64)>, // berkas, posisi, batas
    due: Option<Instant>,
    last: String,
    note: String,
    prefetches: u64,
    dirty: bool,
    saved: Instant,
}

impl Predictor {
    fn load() -> Self {
        let mut p = Predictor {
            next: HashMap::new(),
            files: HashMap::new(),
            scanned: HashSet::new(),
            done: HashMap::new(),
            queue: VecDeque::new(),
            due: None,
            last: String::new(),
            note: String::new(),
            prefetches: 0,
            dirty: false,
            saved: Instant::now(),
        };
        for line in fs::read_to_string(MODEL).unwrap_or_default().lines() {
            let mut f = line.split('\t');
            match (f.next(), f.next(), f.next(), f.next()) {
                (Some("T"), Some(from), Some(to), Some(n)) => {
                    if let Ok(n) = n.parse::<u32>() {
                        p.next.entry(from.to_string()).or_default().push((to.to_string(), n));
                    }
                }
                (Some("F"), Some(pkg), Some(path), None) => {
                    p.files.entry(pkg.to_string()).or_default().push(path.to_string());
                }
                _ => {}
            }
        }
        p
    }

    fn save(&mut self) {
        self.saved = Instant::now();
        if !self.dirty {
            return;
        }
        let mut out = String::new();
        for (from, list) in &self.next {
            for (to, n) in list {
                out += &format!("T\t{from}\t{to}\t{n}\n");
            }
        }
        for (pkg, list) in &self.files {
            for path in list {
                out += &format!("F\t{pkg}\t{path}\n");
            }
        }
        if fs::write(MODEL_TMP, out).and_then(|_| fs::rename(MODEL_TMP, MODEL)).is_ok() {
            self.dirty = false;
        }
    }

    fn learn(&mut self, to: &str) {
        if !self.last.is_empty() && self.last != to {
            let list = self.next.entry(self.last.clone()).or_default();
            match list.iter_mut().find(|(p, _)| *p == to) {
                Some((_, n)) => *n += 1,
                None => list.push((to.to_string(), 1)),
            }
            // kebiasaan lama pudar perlahan
            if list.iter().map(|(_, n)| n).sum::<u32>() > 64 {
                list.iter_mut().for_each(|(_, n)| *n /= 2);
                list.retain(|(_, n)| *n > 0);
            }
            if list.len() > 8 {
                list.sort_by(|a, b| b.1.cmp(&a.1));
                list.truncate(8);
            }
            self.dirty = true;
        }
        self.last = to.to_string();
    }

    fn scan(&mut self, pkg: &str, pid: &str) {
        if !self.scanned.insert(pkg.to_string()) {
            return;
        }
        let files = mapped_files(pid);
        if !files.is_empty() && self.files.get(pkg) != Some(&files) {
            self.files.insert(pkg.to_string(), files);
            self.dirty = true;
        }
    }

    /// Penerus paling mungkin (maks. 2, masing-masing minimal 25%)
    fn candidates(&self, recent: &VecDeque<(String, u32)>) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        if let Some(list) = self.next.get(&self.last) {
            let total: u32 = list.iter().map(|(_, n)| n).sum();
            let mut best: Vec<&(String, u32)> =
                list.iter().filter(|(_, n)| *n >= 2 && *n * 4 >= total).collect();
            best.sort_by(|a, b| b.1.cmp(&a.1));
            out.extend(best.iter().take(2).map(|(p, _)| p.clone()));
        }
        // data belum cukup: app sebelumnya adalah tebakan terbaik
        if out.is_empty() {
            out.extend(recent.iter().map(|(p, _)| p).find(|p| **p != self.last).cloned());
        }
        out
    }

    fn start(&mut self, now: Instant, apps: Vec<String>, budget: u64) {
        let mut left = budget;
        for pkg in apps {
            if left == 0 {
                break;
            }
            if self.done.get(&pkg).is_some_and(|t| now.saturating_duration_since(*t) < REPEAT_GAP) {
                continue;
            }
            let before = left;
            for path in self.files.get(&pkg).into_iter().flatten() {
                if left == 0 {
                    break;
                }
                let Ok(file) = File::open(path) else { continue };
                let len = file.metadata().map_or(0, |m| m.len()).min(left);
                left -= len;
                self.queue.push_back((file, 0, len));
            }
            if left == before {
                self.scanned.remove(&pkg); // berkas hilang (app diperbarui): pelajari ulang
                continue;
            }
            self.note = format!("{pkg} {} MB", (before - left) / MB);
            self.prefetches += 1;
            self.done.insert(pkg, now);
        }
    }

    /// Minta kernel memuat sedikit demi sedikit, tanpa menahan loop utama
    fn step(&mut self) {
        let mut left = STEP;
        while left > 0 {
            let Some((file, pos, end)) = self.queue.front_mut() else { return };
            let len = CHUNK.min(*end - *pos);
            // SAFETY: fd valid selama File masih di antrean
            unsafe { posix_fadvise64(file.as_raw_fd(), *pos as i64, len as i64, POSIX_FADV_WILLNEED) };
            *pos += len;
            left = left.saturating_sub(len.max(1));
            if *pos >= *end {
                self.queue.pop_front();
            }
        }
    }
}

// ------------------------------- Continuity ---------------------------------

struct App {
    pkg: String,
    uid: u32,
    pid: String,
}

/// App yang sedang di layar: anggota grup top-app dengan oom_score_adj 0
fn top_apps() -> Vec<App> {
    let procs = fs::read_to_string(TOP[0])
        .or_else(|_| fs::read_to_string(TOP[1]))
        .unwrap_or_default();
    let mut apps: Vec<App> = procs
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
            Some(App { pkg, uid, pid: pid.to_string() })
        })
        .collect();
    apps.sort_by_key(|a| a.uid);
    apps.dedup_by_key(|a| a.uid);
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

/// Bagi anggaran rata ke `keep` app terbaru yang masih hidup
fn apply(cfg: &Config, recent: &VecDeque<(String, u32)>, applied: &mut Vec<PathBuf>) -> (String, String) {
    let budget = cfg.budget_mb.min(meminfo_mb("MemTotal:") / 8);
    let live: Vec<(&str, PathBuf)> = recent
        .iter()
        .filter(|(pkg, _)| !cfg.ignored(pkg))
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

fn update(
    on: bool,
    cfg: &Config,
    recent: &VecDeque<(String, u32)>,
    applied: &mut Vec<PathBuf>,
) -> (String, String) {
    if !on {
        if !applied.is_empty() {
            reset();
            applied.clear();
        }
        return ("[Disabled] continuity mati".into(), String::new());
    }
    apply(cfg, recent, applied)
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

// ----------------------------------- Inti -----------------------------------

fn main() {
    let arg = std::env::args().nth(1).unwrap_or_default();
    if arg == "reset" {
        reset();
        recover();
        return;
    }
    let moddir = PathBuf::from(if arg.is_empty() { "/data/adb/modules/antaru_boost" } else { arg.as_str() });

    let controllers = fs::read_to_string(format!("{CGROOT}/cgroup.controllers")).unwrap_or_default();
    let blocked = if !controllers.split_whitespace().any(|c| c == "memory") {
        Some("[Unavailable] cgroup v2 memory tidak tersedia")
    } else if !TOP.iter().any(|p| Path::new(p).exists()) {
        Some("[Unavailable] grup top-app tidak ada")
    } else {
        None
    };

    for sig in [2, 15] {
        // SAFETY: handler hanya menulis satu atomic (SIGINT, SIGTERM)
        unsafe { signal(sig, on_signal) };
    }
    reset();
    recover();

    let mut cfg = Config::load();
    let mut fg = FrameGuard::new();
    let mut pred = Predictor::load();
    let mut screen = Screen::find();
    let switch = watch_modify(&SWITCH);
    let mut psi: [Option<File>; 4] = [None, None, None, None];
    let (mut on, mut awake, mut low) = (false, true, false);
    let (mut fg_on, mut predict_on) = (false, false);
    let (mut target, mut launch) = (3000, 0);
    let mut front: Vec<App> = Vec::new();
    let mut recent: VecDeque<(String, u32)> = VecDeque::new();
    let mut applied = Vec::new();
    let mut seen = String::new();
    let mut cont = (
        blocked.unwrap_or("[Waiting] menunggu perpindahan app").to_string(),
        String::new(),
    );
    let mut reported = (String::new(), String::new());
    let mut next_tick = Instant::now();
    let mut last_scan = next_tick;
    let mut scan_at: Option<Instant> = None;
    let mut again = false;
    let (mut mem_until, mut io_until) = (next_tick, next_tick);

    while !STOP.load(Relaxed) {
        let now = Instant::now();
        fg.expire(now);

        let tick = now >= next_tick;
        if tick {
            cfg = Config::load();
            on = cfg.enabled && !moddir.join("disable").exists() && !moddir.join("remove").exists();
            awake = screen.on();
            low = battery_low();
            fg_on = on && awake && cfg.frameguard;
            predict_on = on && awake && !low && cfg.predict;

            // baterai lemah: dorongan lebih kecil, jatah separuh
            let cut = if low { 10 } else { 0 };
            target = cfg.target_percent.saturating_sub(cut).max(10) * 100;
            launch = match cfg.launch_percent {
                0 => 0,
                p => p.saturating_sub(cut).max(10) * 100,
            };
            fg.duty = if low { cfg.duty_percent / 2 } else { cfg.duty_percent };

            if fg_on && fg.groups.is_empty() {
                fg.groups = ["top-app", "foreground"].iter().filter_map(|n| Group::open(n)).collect();
            }
            if !fg_on {
                fg.release();
            }
            let want_cpu = fg_on && !fg.groups.is_empty();
            for (i, slot) in psi.iter_mut().enumerate() {
                let want = if i == 0 { want_cpu } else { predict_on };
                if !want {
                    *slot = None;
                } else if slot.is_none() {
                    *slot = psi_open(PSI[i]);
                }
            }
            if !predict_on {
                pred.queue.clear();
                pred.due = None;
            }
            if pred.saved.elapsed() >= SAVE_GAP {
                pred.save();
            }
            if awake {
                scan_at = Some(now);
            }
            let secs = if !awake { 15 } else if switch.is_some() { 5 } else { 2 };
            next_tick = now + Duration::from_secs(secs);
        }

        // Pergantian app di layar
        let mut changed = false;
        if scan_at.is_some_and(|t| now >= t) {
            scan_at = None;
            last_scan = now;
            let apps = top_apps();
            changed = !apps.is_empty()
                && apps.iter().map(|a| &a.pkg).ne(front.iter().map(|a| &a.pkg));
            if changed {
                again = false;
                let newcomer = !front.is_empty()
                    && apps.iter().any(|a| front.iter().all(|f| f.pkg != a.pkg));
                if newcomer && fg_on && launch > 0 {
                    fg.launches += 1;
                    fg.boost(now, launch, Duration::from_millis(cfg.launch_ms));
                }
                for a in apps.iter().filter(|a| !cfg.ignored(&a.pkg)) {
                    recent.retain(|(_, uid)| *uid != a.uid);
                    recent.push_front((a.pkg.clone(), a.uid));
                }
                recent.truncate(16);
                if predict_on {
                    let real = apps.iter().find(|a| !cfg.ignored(&a.pkg));
                    if let Some(a) = real {
                        pred.learn(&a.pkg);
                    }
                    // jangan bersaing dengan app yang sedang dibuka; di launcher, lebih cepat
                    pred.queue.clear();
                    let wait = if real.is_some() { 3000 } else { 600 };
                    pred.due = Some(now + Duration::from_millis(wait));
                }
                front = apps;
            } else if again {
                again = false;
                scan_at = Some(now + SCAN_GAP);
            }
        }

        if blocked.is_none() && (tick || changed) {
            let cont_on = on && cfg.continuity;
            let names: Vec<&str> = front.iter().map(|a| a.pkg.as_str()).collect();
            let key = format!("{cont_on} {} {} {} {names:?}", cfg.budget_mb, cfg.keep, cfg.ignore);
            if key != seen {
                seen = key;
                cont = update(cont_on, &cfg, &recent, &mut applied);
            }
        }

        // Predict: hanya saat memori dan I/O tenang
        let calm = now >= mem_until && now >= io_until && psi[1..].iter().all(Option::is_some);
        if predict_on {
            if !calm {
                pred.queue.clear();
            }
            if pred.due.is_some_and(|t| now >= t) {
                pred.due = None;
                if calm {
                    if let Some(a) = front.iter().find(|a| a.pkg == pred.last) {
                        pred.scan(&a.pkg, &a.pid);
                    }
                    let budget = (cfg.readahead_mb * MB).min(meminfo_mb("MemAvailable:") * MB / 8);
                    let apps = pred.candidates(&recent);
                    pred.start(now, apps, budget);
                }
            }
            pred.step();
        }

        if tick || changed {
            let fg_line = if !(on && cfg.frameguard) {
                "mati"
            } else if awake && fg.groups.is_empty() {
                "tidak tersedia (cpu.uclamp.min)"
            } else if awake && psi[0].is_none() {
                "tidak tersedia (PSI)"
            } else {
                "aktif"
            };
            let predict_line = if on && cfg.predict { "aktif" } else { "mati" };
            let status = (
                format!("{} | FrameGuard {fg_line} | Predict {predict_line}", cont.0),
                format!(
                    "{}layar={}\nmode={}\nframeguard_pulses={}\nlaunch_boosts={}\nframeguard_hal_overrides={}\nboost_total_s={}\npredict_apps={}\npredict_prefetches={}\npredict_last={}\n",
                    cont.1,
                    if awake { "nyala" } else { "mati" },
                    if low { "hemat" } else { "normal" },
                    fg.pulses,
                    fg.launches,
                    fg.overrides,
                    fg.boosted.as_secs(),
                    pred.files.len(),
                    pred.prefetches,
                    pred.note,
                ),
            );
            if status != reported {
                report(&moddir, &status.0, &status.1);
                reported = status;
            }
        }

        // Tidur sampai ada event atau tenggat terdekat (tidak membangunkan HP yang suspend)
        let mut fds = [PollFd { fd: -1, events: 0, revents: 0 }; 6];
        for (slot, file) in fds.iter_mut().zip(&psi) {
            if let Some(file) = file {
                *slot = PollFd { fd: file.as_raw_fd(), events: POLLPRI, revents: 0 };
            }
        }
        if let Some(p) = &fg.pulse {
            fds[4] = PollFd { fd: fg.groups[p.group].watch.as_raw_fd(), events: POLLIN, revents: 0 };
        }
        if let Some(w) = &switch {
            fds[5] = PollFd { fd: w.as_raw_fd(), events: POLLIN, revents: 0 };
        }
        let wake = [
            fg.pulse.as_ref().map(|p| p.end),
            scan_at,
            pred.due,
            (!pred.queue.is_empty()).then(|| now + STEP_GAP),
        ]
        .iter()
        .flatten()
        .fold(next_tick, |a, &b| a.min(b));
        let ms = wake.saturating_duration_since(Instant::now()).as_micros().div_ceil(1000) as i32;
        // SAFETY: fds adalah array PollFd valid sepanjang 6
        if unsafe { poll(fds.as_mut_ptr(), 6, ms) } <= 0 {
            continue; // tenggat tercapai, atau diputus sinyal
        }

        let now = Instant::now();
        for (i, fd) in fds[..4].iter().enumerate() {
            if fd.revents & (POLLERR | POLLNVAL) != 0 {
                psi[i] = None; // dipasang lagi di tick berikutnya
            } else if fd.revents & POLLPRI != 0 {
                match i {
                    0 => fg.boost(now, target, Duration::from_millis(cfg.hold_ms)),
                    1 | 2 => mem_until = now + MEM_LINGER,
                    _ => io_until = now + IO_LINGER,
                }
            }
        }
        if fds[4].revents & POLLIN != 0 {
            fg.defend();
        }
        if fds[5].revents & POLLIN != 0 {
            if let Some(w) = &switch {
                drain(w);
            }
            if screen.on() != awake {
                next_tick = now; // layar baru menyala atau mati
            } else if awake {
                scan_at.get_or_insert(now.max(last_scan + SCAN_GAP));
                again = true;
            }
        }
    }

    // Keluar bersih: semua nilai kembali seperti semula
    fg.release();
    reset();
    pred.save();
    report(&moddir, "[Stopped] daemon berhenti", "");
}
