//! antaru_boost + Lipton (port userspace dari lipton core, FrameGuard, Predict).
//!
//! - Continuity: perlindungan memory.low untuk app yang baru dipakai.
//! - FrameGuard: saat CPU berebut, atau jari menyentuh/mengangkat dari layar,
//!   naikkan cpu.uclamp.min app di layar secara singkat. Timpaan Power HAL selama
//!   pulsa langsung dibalas; thermal tidak disentuh.
//! - Predict: izin dan anggaran prefetch untuk agen Launch.
//!
//! Satu thread yang tidur di poll(): bangun oleh PSI, input sentuh, inotify, atau tick
//! (2 detik saat aktif, 30 detik saat semua fitur mati).
//!
//! Kunci antaru_boost.conf (bawaan):
//!   enabled=1 continuity=1 budget_mb=256 keep=4 ignore=...
//!   frameguard=1 target_percent=40 (10-60) hold_ms=800 (200-2000)
//!   touch=1 touch_hold_ms=700 (200-2000)
//!   predict=0 readahead_mb=32 (4-128)

use std::collections::VecDeque;
use std::ffi::{c_char, CString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Cursor, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime};

const CGROOT: &str = "/sys/fs/cgroup";
const CONF_DIR: &str = "/data/adb";
const CONF: &str = "/data/adb/antaru_boost.conf";
// /dev adalah tmpfs: tidak mengikis flash, dan bersih saat reboot
const STATUS: &str = "/dev/antaru_boost.status";
const FG_STATE: &str = "/dev/lipton_fg.state";
const BUDGET: &str = "/dev/lipton_predict.budget";
const ACTIVITY: &str = "/dev/lipton_predict.activity";
const MB: u64 = 1024 * 1024;
const TICK: Duration = Duration::from_secs(2);
const TICK_IDLE: Duration = Duration::from_secs(30);
const TOUCH_RESCAN: Duration = Duration::from_secs(30);
const MAX_PULSE: Duration = Duration::from_secs(2); // batas keras satu pulsa
const COOLDOWN: Duration = Duration::from_secs(1); // jeda setelah kena batas keras
const MEM_LINGER: Duration = Duration::from_millis(1600);
const IO_LINGER: Duration = Duration::from_millis(1200);
const AGENT_TTL: Duration = Duration::from_secs(15);
const TOP: [&str; 2] = ["/dev/cpuset/top-app/cgroup.procs", "/dev/cpuctl/top-app/cgroup.procs"];
// Urutan: cpu, mem some, mem full, io.
// NUL di akhir wajib: kernel menimpa byte terakhir yang ditulis.
const PSI: [(&str, &[u8]); 4] = [
    ("/proc/pressure/cpu", b"some 20000 500000"),
    ("/proc/pressure/memory", b"some 15000 500000"),
    ("/proc/pressure/memory", b"full 5000 500000"),
    ("/proc/pressure/io", b"some 25000 500000"),
];

// Slot poll: 0-3 PSI, 4 grup pulsa, 5 config, 6.. perangkat sentuh
const SLOT_PULSE: usize = 4;
const SLOT_CONF: usize = 5;
const SLOT_TOUCH: usize = 6;
const MAX_TOUCH: usize = 4;
const NFDS: usize = SLOT_TOUCH + MAX_TOUCH;

// ------------------------------- FFI bionic ---------------------------------

const POLLIN: i16 = 0x1;
const POLLPRI: i16 = 0x2;
const POLLERR: i16 = 0x8;
const POLLHUP: i16 = 0x10;
const POLLNVAL: i16 = 0x20;
const O_NONBLOCK: i32 = 0o4000;
const O_CLOEXEC: i32 = 0o2000000;
const IN_MODIFY: u32 = 0x2;
const IN_CLOSE_WRITE: u32 = 0x8;
const IN_MOVED_TO: u32 = 0x80;

// linux/input.h
const EV_ABS: u16 = 0x03;
const ABS_MT_POSITION_X: u32 = 0x35;
const ABS_MT_TRACKING_ID: u16 = 0x39;
// _IOW('E', 0x93, struct input_mask)
const EVIOCSMASK: IoctlReq = 0x4010_4593;
const USZ: usize = std::mem::size_of::<usize>();
// struct input_event: timeval (2 x usize) + type u16 + code u16 + value i32
const EV_SIZE: usize = 2 * USZ + 8;

#[cfg(target_os = "android")]
type IoctlReq = i32;
#[cfg(not(target_os = "android"))]
type IoctlReq = std::ffi::c_ulong;

#[repr(C)]
#[derive(Clone, Copy)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

#[repr(C)]
struct InputMask {
    kind: u32,
    codes_size: u32,
    codes_ptr: u64,
}

#[cfg(target_os = "android")]
type Nfds = u32;
#[cfg(not(target_os = "android"))]
type Nfds = std::ffi::c_ulong;

unsafe extern "C" {
    fn poll(fds: *mut PollFd, n: Nfds, timeout_ms: i32) -> i32;
    fn inotify_init1(flags: i32) -> i32;
    fn inotify_add_watch(fd: i32, path: *const c_char, mask: u32) -> i32;
    fn signal(sig: i32, handler: extern "C" fn(i32)) -> usize;
    fn ioctl(fd: i32, req: IoctlReq, ...) -> i32;
    fn setpriority(which: i32, who: u32, prio: i32) -> i32;
}

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: i32) {
    STOP.store(true, Relaxed);
}

// ------------------------------- Pengaturan ---------------------------------

fn split_list(s: &str) -> Vec<String> {
    s.split(',').map(str::trim).filter(|p| !p.is_empty()).map(String::from).collect()
}

struct Config {
    enabled: bool,
    continuity: bool,
    budget_mb: u64,
    keep: usize,
    ignore: Vec<String>,
    frameguard: bool,
    target_percent: u32,
    hold_ms: u64,
    touch: bool,
    touch_hold_ms: u64,
    predict: bool,
    readahead_mb: u32,
}

impl Config {
    fn load() -> Self {
        let mut c = Config {
            enabled: true,
            continuity: true,
            budget_mb: 256,
            keep: 4,
            ignore: split_list(
                "com.android.systemui,com.android.launcher3,com.google.android.apps.nexuslauncher",
            ),
            frameguard: true,
            target_percent: 40,
            hold_ms: 800,
            touch: true,
            touch_hold_ms: 700,
            predict: false,
            readahead_mb: 32,
        };
        for line in fs::read_to_string(CONF).unwrap_or_default().lines() {
            let Some((k, v)) = line.split_once('=') else { continue };
            let v = v.trim();
            match k.trim() {
                "enabled" => c.enabled = v != "0",
                "continuity" => c.continuity = v != "0",
                "budget_mb" => c.budget_mb = v.parse().unwrap_or(256),
                "keep" => c.keep = v.parse().unwrap_or(4),
                "ignore" => c.ignore = split_list(v),
                "frameguard" => c.frameguard = v != "0",
                "target_percent" => c.target_percent = v.parse().unwrap_or(40),
                "hold_ms" => c.hold_ms = v.parse().unwrap_or(800),
                "touch" => c.touch = v != "0",
                "touch_hold_ms" => c.touch_hold_ms = v.parse().unwrap_or(700),
                "predict" => c.predict = v != "0",
                "readahead_mb" => c.readahead_mb = v.parse().unwrap_or(32),
                _ => {}
            }
        }
        c.budget_mb = c.budget_mb.clamp(16, 1024) / 16 * 16;
        c.keep = c.keep.clamp(1, 8);
        c.target_percent = c.target_percent.clamp(10, 60);
        c.hold_ms = c.hold_ms.clamp(200, 2000);
        c.touch_hold_ms = c.touch_hold_ms.clamp(200, 2000);
        c.readahead_mb = c.readahead_mb.clamp(4, 128);
        c
    }

    fn ignored(&self, pkg: &str) -> bool {
        self.ignore.iter().any(|p| p == pkg)
    }
}

fn conf_mtime() -> Option<SystemTime> {
    fs::metadata(CONF).and_then(|m| m.modified()).ok()
}

// ------------------------------- Input sentuh -------------------------------

/// Kernel hanya meneruskan ABS_MT_TRACKING_ID (jari turun/naik) ke fd ini,
/// jadi scroll (~500 event/detik) tidak membangunkan daemon.
/// false = kernel menolak filter; perangkat tidak dipakai supaya tidak boros baterai.
fn filter_touch(f: &File) -> bool {
    let mut bits = [0u8; 8];
    let code = ABS_MT_TRACKING_ID as usize;
    bits[code / 8] |= 1 << (code % 8);
    let mask = InputMask { kind: EV_ABS as u32, codes_size: bits.len() as u32, codes_ptr: bits.as_ptr() as u64 };
    // SAFETY: fd valid; mask dan bits hidup selama pemanggilan
    unsafe { ioctl(f.as_raw_fd(), EVIOCSMASK, &mask as *const InputMask) == 0 }
}

/// Cari touchscreen: perangkat input yang punya ABS_MT_POSITION_X
fn find_touch() -> Vec<File> {
    let list = fs::read_to_string("/proc/bus/input/devices").unwrap_or_default();
    let mut out = Vec::new();
    for block in list.split("

") {
        let mut event = None;
        let mut abs = 0u64;
        for l in block.lines() {
            if let Some(h) = l.strip_prefix("H: Handlers=") {
                event = h.split_whitespace().find(|t| t.starts_with("event")).map(String::from);
            } else if let Some(b) = l.strip_prefix("B: ABS=") {
                // kata terakhir = 64 bit terendah
                abs = b.split_whitespace().last().and_then(|w| u64::from_str_radix(w, 16).ok()).unwrap_or(0);
            }
        }
        if (abs >> ABS_MT_POSITION_X) & 1 == 0 {
            continue;
        }
        let Some(ev) = event else { continue };
        let Ok(f) = OpenOptions::new().read(true).custom_flags(O_NONBLOCK).open(format!("/dev/input/{ev}"))
        else {
            continue;
        };
        if !filter_touch(&f) {
            continue; // tanpa filter, ~500 bangun/detik saat menyentuh: tidak sepadan
        }
        out.push(f);
        if out.len() >= MAX_TOUCH {
            break;
        }
    }
    out
}

/// Kuras event; true kalau ada jari turun/naik
fn read_touch(f: &File) -> io::Result<bool> {
    let mut r: &File = f;
    let mut buf = [0u8; EV_SIZE * 32];
    let mut hit = false;
    loop {
        match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                for c in buf[..n].chunks_exact(EV_SIZE) {
                    let ty = u16::from_ne_bytes([c[2 * USZ], c[2 * USZ + 1]]);
                    let code = u16::from_ne_bytes([c[2 * USZ + 2], c[2 * USZ + 3]]);
                    if ty == EV_ABS && code == ABS_MT_TRACKING_ID {
                        hit = true;
                    }
                }
                if n < buf.len() {
                    break;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(hit)
}

// ------------------------------- FrameGuard ---------------------------------

/// "29.98" atau "max" -> perseratus persen (0..=10000)
fn parse_clamp(s: &str) -> Option<u32> {
    match s.lines().next()?.trim() {
        "max" => Some(10_000),
        v => v.parse::<f32>().ok().map(|p| (p * 100.0).round() as u32),
    }
}

/// inotify: terbangun setiap ada perubahan pada `path` sesuai `mask`
fn watch(path: &str, mask: u32) -> Option<File> {
    let path = CString::new(path).ok()?;
    // SAFETY: flag valid; fd hasilnya langsung dimiliki File
    let fd = unsafe { inotify_init1(O_NONBLOCK | O_CLOEXEC) };
    if fd < 0 {
        return None;
    }
    let file = unsafe { File::from_raw_fd(fd) };
    // SAFETY: path diakhiri NUL dan hidup selama pemanggilan
    (unsafe { inotify_add_watch(fd, path.as_ptr(), mask) } >= 0).then_some(file)
}

/// Buang event inotify yang sudah antre
fn drain(f: &File) {
    let mut r: &File = f;
    let mut buf = [0u8; 512];
    while matches!(r.read(&mut buf), Ok(1..)) {}
}

/// Catat nilai asli sebelum menimpa, supaya bisa dipulihkan kalau daemon mati.
/// Memakai fd yang tetap terbuka: tanpa open/close per pulsa.
fn save_state(state: &Option<File>, path: &str, target: u32, hal: u32) {
    let Some(f) = state else { return };
    let mut buf = [0u8; 160];
    let mut c = Cursor::new(&mut buf[..]);
    if write!(c, "{path}
{target}
{hal}
").is_err() {
        return;
    }
    let n = c.position() as usize;
    let _ = f.set_len(0);
    let _ = f.write_all_at(&buf[..n], 0);
}

/// Daemon mati saat pulsa aktif (mis. SIGKILL): kembalikan nilai sebelumnya
fn recover() {
    let Ok(state) = fs::read_to_string(FG_STATE) else { return };
    let mut lines = state.lines();
    if let Some(path) = lines.next() {
        let mut nums = lines.filter_map(|l| l.parse::<u32>().ok());
        if let (Some(target), Some(hal)) = (nums.next(), nums.next()) {
            if fs::read_to_string(path).ok().and_then(|s| parse_clamp(&s)) == Some(target) {
                let _ = fs::write(path, format!("{}.{:02}
", hal / 100, hal % 100));
            }
        }
    }
    let _ = fs::remove_file(FG_STATE);
}

/// Satu cgroup CPU; fd dibuka sekali supaya jalur pulsa tidak mencari path lagi
struct Group {
    path: String,
    procs: File,
    clamp: File,
    watch: File,
}

impl Group {
    fn open(name: &str) -> Option<Self> {
        ["/dev/cpuctl", CGROOT].iter().find_map(|root| {
            let path = format!("{root}/{name}/cpu.uclamp.min");
            let clamp = OpenOptions::new().read(true).write(true).open(&path).ok()?;
            let watch = watch(&path, IN_MODIFY)?;
            let procs = File::open(format!("{root}/{name}/cgroup.procs")).ok()?;
            Some(Group { path, procs, clamp, watch })
        })
    }

    fn busy(&self) -> bool {
        let mut b = [0u8; 1];
        self.procs.read_at(&mut b, 0).is_ok_and(|n| n > 0)
    }

    fn read(&self) -> Option<u32> {
        let mut buf = [0u8; 16];
        let n = self.clamp.read_at(&mut buf, 0).ok()?;
        parse_clamp(std::str::from_utf8(&buf[..n]).ok()?)
    }

    fn write(&self, value: u32) -> io::Result<()> {
        let mut b = [0u8; 12];
        let mut c = Cursor::new(&mut b[..]);
        write!(c, "{}.{:02}
", value / 100, value % 100)?;
        let n = c.position() as usize;
        self.clamp.write_all_at(&b[..n], 0)
    }

    fn drain(&self) {
        drain(&self.watch);
    }
}

struct Pulse {
    group: usize,
    target: u32,
    hal: u32, // nilai terakhir milik platform; dipulihkan setelah pulsa
    end: Instant,
    cap: Instant,
}

struct FrameGuard {
    groups: Vec<Group>, // urut prioritas: top-app, foreground
    pulse: Option<Pulse>,
    state: Option<File>,
    cooldown: Instant,
    pulses: u64,
    overrides: u64,
}

impl FrameGuard {
    fn new() -> Self {
        let state = OpenOptions::new().write(true).create(true).truncate(true).open(FG_STATE).ok();
        FrameGuard {
            groups: Vec::new(),
            pulse: None,
            state,
            cooldown: Instant::now(),
            pulses: 0,
            overrides: 0,
        }
    }

    /// Event PSI CPU atau sentuhan: mulai pulsa, atau perpanjang sampai batas keras
    fn contention(&mut self, now: Instant, target: u32, hold: Duration) {
        if let Some(p) = &mut self.pulse {
            p.end = p.end.max((now + hold).min(p.cap));
            return;
        }
        if now < self.cooldown {
            return;
        }
        let Some(group) = self.groups.iter().position(Group::busy) else { return };
        let Some(hal) = self.groups[group].read() else { return };
        if hal >= target {
            return; // platform sudah memberi sebesar itu atau lebih
        }
        self.pulse = Some(Pulse { group, target, hal, end: now + hold, cap: now + MAX_PULSE });
        self.pulses += 1;
        self.enforce();
    }

    /// Tulis target, lalu pastikan tidak ada yang menyelip di antaranya
    fn enforce(&mut self) {
        let Some(p) = &mut self.pulse else { return };
        let g = &self.groups[p.group];
        // maks. 3 putaran supaya tidak pernah berputar tanpa henti
        for _ in 0..3 {
            save_state(&self.state, &g.path, p.target, p.hal);
            if g.write(p.target).is_err() {
                return;
            }
            g.drain(); // event dari tulisan sendiri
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
    /// Sama atau lebih tinggi: biarkan.
    fn defend(&mut self) {
        let Some(p) = &mut self.pulse else { return };
        let g = &self.groups[p.group];
        g.drain();
        let Some(cur) = g.read() else { return };
        if cur == p.target {
            return; // tidak ada yang berubah; jangan timpa nilai HAL yang tercatat
        }
        p.hal = cur;
        if cur < p.target {
            self.overrides += 1;
            self.enforce();
        } else {
            save_state(&self.state, &g.path, p.target, cur);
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
        let g = &self.groups[p.group];
        // pulihkan hanya kalau nilainya masih tulisan kita
        if g.read() != Some(p.target) || g.write(p.hal).is_ok() {
            if let Some(f) = &self.state {
                let _ = f.set_len(0); // kosong = tidak ada yang perlu dipulihkan
            }
        }
    }
}

// ------------------------------ PSI & Predict -------------------------------

fn psi_open((path, trigger): (&str, &[u8])) -> Option<File> {
    let mut f = OpenOptions::new().read(true).write(true).custom_flags(O_NONBLOCK).open(path).ok()?;
    f.write_all(trigger).ok()?;
    Some(f)
}

/// Keadaan agen Launch; mtime berkas activity adalah heartbeat-nya
fn agent_state() -> &'static str {
    let fresh = fs::metadata(ACTIVITY)
        .and_then(|m| m.modified())
        .is_ok_and(|t| t.elapsed().is_ok_and(|age| age < AGENT_TTL));
    if !fresh {
        return "agent_inactive";
    }
    match fs::read_to_string(ACTIVITY).unwrap_or_default().trim() {
        "learning" => "agent_learning",
        "prefetching" => "agent_prefetching",
        "limited" => "agent_reports_limit",
        _ => "agent_idle",
    }
}

/// Tulis lalu rename, supaya agen tidak pernah membaca setengah isi
fn publish(budget: &str) {
    const TMP: &str = "/dev/lipton_predict.budget.tmp";
    if fs::write(TMP, budget).is_ok() {
        let _ = fs::rename(TMP, BUDGET);
    }
}

// ------------------------------- Continuity ---------------------------------

type App = (String, u32);

/// Cache: kalau daftar PID top-app tidak berubah, hasil pemindaian dipakai ulang
#[derive(Default)]
struct TopCache {
    procs: String,
    apps: Vec<App>,
    valid: bool,
}

/// App yang sedang di layar: anggota grup top-app dengan oom_score_adj 0
fn top_apps(cache: &mut TopCache) -> Vec<App> {
    let procs = fs::read_to_string(TOP[0])
        .or_else(|_| fs::read_to_string(TOP[1]))
        .unwrap_or_default();
    if cache.valid && procs == cache.procs {
        return cache.apps.clone();
    }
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
            let cmd = fs::read(format!("{dir}/cmdline")).ok()?;
            let end = cmd.iter().position(|&c| c == 0 || c == b':').unwrap_or(cmd.len());
            if end == 0 {
                return None;
            }
            Some((String::from_utf8_lossy(&cmd[..end]).into_owned(), uid))
        })
        .collect();
    apps.sort_by_key(|a| a.1);
    apps.dedup_by_key(|a| a.1);
    cache.procs = procs;
    cache.apps = apps.clone();
    cache.valid = true;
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
    static RAM: OnceLock<u64> = OnceLock::new();
    *RAM.get_or_init(|| {
        fs::read_to_string("/proc/meminfo")
            .ok()
            .and_then(|s| s.split_whitespace().nth(1)?.parse::<u64>().ok())
            .map_or(4096, |kb| kb / 1024)
    })
}

/// Bagi anggaran rata ke `keep` app terbaru yang masih hidup
fn apply(cfg: &Config, recent: &VecDeque<App>, applied: &mut Vec<PathBuf>) -> (String, String) {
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
                detail += &format!("{pkg}: {} MB
", share / MB);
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

/// Status ke file (tmpfs), dan ke deskripsi module supaya terlihat di manager
fn report(moddir: &Path, line: &str, detail: &str) {
    let _ = fs::write(STATUS, format!("{line}
{detail}"));
    let prop = moddir.join("module.prop");
    if let Ok(old) = fs::read_to_string(&prop) {
        let new: String = old
            .lines()
            .map(|l| {
                if l.starts_with("description=") {
                    format!("description={line}
")
                } else {
                    format!("{l}
")
                }
            })
            .collect();
        if new != old {
            let _ = fs::write(&prop, new);
        }
    }
}

fn update(
    on: bool,
    cfg: &Config,
    top: Vec<App>,
    recent: &mut VecDeque<App>,
    applied: &mut Vec<PathBuf>,
) -> (String, String) {
    if !on {
        if !applied.is_empty() {
            reset();
            applied.clear();
        }
        return ("[Disabled] continuity mati".into(), String::new());
    }
    for (pkg, uid) in top {
        if !cfg.ignored(&pkg) {
            recent.retain(|(_, u)| *u != uid);
            recent.push_front((pkg, uid));
        }
    }
    recent.truncate(16);
    apply(cfg, recent, applied)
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

    // Continuity yang tidak tersedia tidak lagi mematikan fitur lain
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
    // Bangun lebih cepat saat ada event: pulsa harus tertulis sebelum frame pertama
    // SAFETY: panggilan sederhana; kegagalan (tanpa hak) tidak berbahaya
    unsafe { setpriority(0, 0, -8) };

    reset();
    recover();

    let mut cfg = Config::load();
    let mut cfg_mtime = conf_mtime();
    let mut cfg_gen: u64 = 0;
    let conf_watch = watch(CONF_DIR, IN_MODIFY | IN_CLOSE_WRITE | IN_MOVED_TO);

    let mut fg = FrameGuard::new();
    let mut psi: [Option<File>; 4] = [None, None, None, None];
    let mut touch: Vec<File> = Vec::new();
    let mut touch_scan_at = Instant::now();
    let (mut fg_on, mut predict_on) = (false, false);
    let mut recent: VecDeque<App> = VecDeque::new();
    let mut applied = Vec::new();
    let mut top_cache = TopCache::default();
    let mut seen: Option<(bool, u64)> = None;
    let mut seen_top: Vec<App> = Vec::new();
    let mut cont = (
        blocked.unwrap_or("[Waiting] menunggu perpindahan app").to_string(),
        String::new(),
    );
    let mut reported = (String::new(), String::new());
    let mut last_budget: Option<(u8, u32, &'static str)> = None;
    let mut next_tick = Instant::now();
    let mut mem_until = next_tick;
    let mut io_until = next_tick;

    while !STOP.load(Relaxed) {
        let now = Instant::now();
        fg.expire(now);

        let tick = now >= next_tick;
        if tick {
            let m = conf_mtime();
            if m != cfg_mtime {
                cfg = Config::load();
                cfg_mtime = m;
                cfg_gen += 1;
            }
            let on = cfg.enabled && !moddir.join("disable").exists() && !moddir.join("remove").exists();
            fg_on = on && cfg.frameguard;
            predict_on = on && cfg.predict;
            let cont_on = on && cfg.continuity;
            let idle = !fg_on && !predict_on && !cont_on && fg.pulse.is_none();
            next_tick = now + if idle { TICK_IDLE } else { TICK };

            if fg_on && fg.groups.is_empty() {
                fg.groups = ["top-app", "foreground"].iter().filter_map(|n| Group::open(n)).collect();
            }
            if fg.pulse.as_ref().is_some_and(|p| !fg_on || p.target != cfg.target_percent * 100) {
                fg.release();
            }
            // trigger PSI hanya dipasang untuk fitur yang menyala
            let want_cpu = fg_on && !fg.groups.is_empty();
            for (i, slot) in psi.iter_mut().enumerate() {
                let want = if i == 0 { want_cpu } else { predict_on };
                if !want {
                    *slot = None;
                } else if slot.is_none() {
                    *slot = psi_open(PSI[i]);
                }
            }

            // perangkat sentuh hanya dibuka saat fiturnya menyala
            if want_cpu && cfg.touch {
                if touch.is_empty() && now >= touch_scan_at {
                    touch = find_touch();
                    touch_scan_at = now + TOUCH_RESCAN;
                }
            } else {
                touch.clear();
            }

            if blocked.is_none() {
                let top = if cont_on { top_apps(&mut top_cache) } else { Vec::new() };
                // hanya menulis kalau app di layar atau pengaturan berubah
                if seen != Some((cont_on, cfg_gen)) || top != seen_top {
                    seen = Some((cont_on, cfg_gen));
                    seen_top = top.clone();
                    cont = update(cont_on, &cfg, top, &mut recent, &mut applied);
                }
            }
        }

        // Predict: tekanan memori atau I/O menutup anggaran prefetch
        let reason = if !predict_on {
            "disabled"
        } else if psi[1..].iter().any(Option::is_none) {
            "psi_unavailable"
        } else if now < mem_until {
            "memory_pressure"
        } else if now < io_until {
            "io_pressure"
        } else {
            "ok"
        };
        let (allowed, mb) = if reason == "ok" { (1u8, cfg.readahead_mb) } else { (0u8, 0) };
        if last_budget != Some((allowed, mb, reason)) {
            last_budget = Some((allowed, mb, reason));
            publish(&format!("allowed={allowed}
max_read_mb={mb}
reason={reason}
"));
        }

        if tick {
            let fg_line = if !fg_on {
                "mati"
            } else if fg.groups.is_empty() {
                "tidak tersedia (cpu.uclamp.min)"
            } else if psi[0].is_none() {
                "tidak tersedia (PSI)"
            } else {
                "aktif"
            };
            let status = (
                format!("{} | FrameGuard {fg_line}", cont.0),
                format!(
                    "{}frameguard_pulses={}
frameguard_hal_overrides={}
touch_devices={}
predict={}
",
                    cont.1,
                    fg.pulses,
                    fg.overrides,
                    touch.len(),
                    if reason == "ok" { agent_state() } else { reason },
                ),
            );
            if status != reported {
                report(&moddir, &status.0, &status.1);
                reported = status;
            }
        }

        // Tidur sampai ada event atau tenggat terdekat (tidak membangunkan HP yang suspend)
        let mut fds = [PollFd { fd: -1, events: 0, revents: 0 }; NFDS];
        for (slot, file) in fds.iter_mut().zip(&psi) {
            if let Some(file) = file {
                *slot = PollFd { fd: file.as_raw_fd(), events: POLLPRI, revents: 0 };
            }
        }
        if let Some(p) = &fg.pulse {
            fds[SLOT_PULSE] = PollFd { fd: fg.groups[p.group].watch.as_raw_fd(), events: POLLIN, revents: 0 };
        }
        if let Some(w) = &conf_watch {
            fds[SLOT_CONF] = PollFd { fd: w.as_raw_fd(), events: POLLIN, revents: 0 };
        }
        for (i, f) in touch.iter().enumerate() {
            fds[SLOT_TOUCH + i] = PollFd { fd: f.as_raw_fd(), events: POLLIN, revents: 0 };
        }
        let wake = [
            fg.pulse.as_ref().map(|p| p.end),
            Some(mem_until).filter(|t| *t > now),
            Some(io_until).filter(|t| *t > now),
        ]
        .iter()
        .flatten()
        .fold(next_tick, |a, &b| a.min(b));
        let ms = wake.saturating_duration_since(Instant::now()).as_micros().div_ceil(1000) as i32;
        // SAFETY: fds adalah array PollFd valid sepanjang NFDS
        if unsafe { poll(fds.as_mut_ptr(), NFDS as Nfds, ms) } <= 0 {
            continue; // tenggat tercapai, atau diputus sinyal
        }

        let now = Instant::now();

        // Sentuhan diproses lebih dulu: ini jalur yang paling peka latensi
        let mut hit = false;
        let mut dead: Vec<usize> = Vec::new();
        for (i, f) in touch.iter().enumerate() {
            let r = fds[SLOT_TOUCH + i].revents;
            if r & (POLLERR | POLLHUP | POLLNVAL) != 0 {
                dead.push(i);
            } else if r & POLLIN != 0 {
                match read_touch(f) {
                    Ok(h) => hit |= h,
                    Err(_) => dead.push(i),
                }
            }
        }
        for i in dead.into_iter().rev() {
            touch.remove(i);
            touch_scan_at = now; // cari ulang di tick berikutnya
        }
        if hit && fg_on {
            fg.contention(now, cfg.target_percent * 100, Duration::from_millis(cfg.touch_hold_ms));
        }

        for (i, fd) in fds[..4].iter().enumerate() {
            if fd.revents & (POLLERR | POLLNVAL) != 0 {
                psi[i] = None; // dipasang lagi di tick berikutnya
            } else if fd.revents & POLLPRI != 0 {
                match i {
                    0 => fg.contention(now, cfg.target_percent * 100, Duration::from_millis(cfg.hold_ms)),
                    1 | 2 => mem_until = now + MEM_LINGER,
                    _ => io_until = now + IO_LINGER,
                }
            }
        }
        if fds[SLOT_PULSE].revents & POLLIN != 0 {
            fg.defend();
        }
        if fds[SLOT_CONF].revents & POLLIN != 0 {
            if let Some(w) = &conf_watch {
                drain(w);
            }
            next_tick = now; // config mungkin berubah: proses di iterasi berikutnya
        }
    }

    // Keluar bersih: semua nilai kembali seperti semula
    fg.release();
    reset();
    let _ = fs::remove_file(FG_STATE);
    let _ = fs::remove_file(BUDGET);
    report(&moddir, "[Stopped] daemon berhenti", "");
}
