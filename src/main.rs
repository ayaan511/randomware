use eframe::egui;
use walkdir::WalkDir;
use rayon::prelude::*;
use crossbeam_channel::{unbounded, Receiver};
use std::fs::{self, File};
use std::io::{Read, BufReader, Write};
use std::path::PathBuf;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use std::thread;
use std::time::Instant;

use sha2::{Sha256, Digest};
use aes_gcm::{Aes256Gcm, Nonce};
use aes_gcm::aead::{Aead, KeyInit};
use rand::RngCore;

const EICAR: &[u8] =
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!";
const MAX_SCAN_BYTES: usize = 2 * 1024 * 1024;

/* ===================== MODELS ===================== */

#[derive(Clone, PartialEq)]
enum Severity {
    Low,
    Suspicious,
    Critical,
}

#[derive(Clone)]
struct ScanResult {
    path: String,
    verdict: String,
    severity: Severity,
}

#[derive(Clone)]
struct UiState {
    scanned: usize,
    total: usize,
    currentPath: String,
    startTime: Instant,
    done: bool,
    results: Vec<ScanResult>,
}

enum View {
    Scan,
    Results,
}

/* ===================== APP ===================== */

struct RandomwareApp {
    scanPath: String,
    state: Option<UiState>,
    rx: Option<Receiver<UiState>>,
    scanning: bool,
    view: View,
    search: String,

    // confirmation
    confirm_remove: Option<String>,
}

impl Default for RandomwareApp {
    fn default() -> Self {
        Self {
            scanPath: "~".into(),
            state: None,
            rx: None,
            scanning: false,
            view: View::Scan,
            search: String::new(),
            confirm_remove: None,
        }
    }
}

/* ===================== PATHS & UTILS ===================== */

fn home() -> PathBuf {
    dirs::home_dir().unwrap()
}

fn quarantine_dir() -> PathBuf {
    home().join(".randomware/quarantine")
}

fn key_path() -> PathBuf {
    home().join(".randomware/key.key")
}

fn expand_path(p: &str) -> PathBuf {
    if p.starts_with("~") {
        let mut b = home();
        if p.len() > 1 {
            b.push(p.trim_start_matches("~/"));
        }
        return b;
    }
    PathBuf::from(p)
}

fn is_cache_path(path: &str) -> bool {
    path.contains("/.cache/")
        || path.contains("Cache/")
        || path.contains("GPUCache")
        || path.contains("shader_cache")
}

fn entropy(data: &[u8]) -> f64 {
    if data.is_empty() { return 0.0; }
    let mut freq = [0usize; 256];
    for &b in data { freq[b as usize] += 1; }
    let len = data.len() as f64;
    let mut e = 0.0;
    for c in freq {
        if c > 0 {
            let p = c as f64 / len;
            e -= p * p.log2();
        }
    }
    e
}

fn format_time(secs: f64) -> String {
    let s = secs.max(0.0) as u64;
    format!("{:02}h {:02}m {:02}s", s / 3600, (s % 3600) / 60, s % 60)
}

/* ===================== CRYPTO ===================== */

fn load_or_create_key() -> Vec<u8> {
    if key_path().exists() {
        fs::read(key_path()).unwrap()
    } else {
        let mut k = vec![0u8; 32];
        rand::thread_rng().fill_bytes(&mut k);
        fs::create_dir_all(key_path().parent().unwrap()).unwrap();
        fs::write(key_path(), &k).unwrap();
        k
    }
}

/* ===================== ACTIONS ===================== */

fn quarantine_file(src: &PathBuf) -> std::io::Result<PathBuf> {
    fs::create_dir_all(quarantine_dir())?;

    let data = fs::read(src)?;
    let mut h = Sha256::new();
    h.update(&data);
    let name = hex::encode(h.finalize());

    let dst = quarantine_dir().join(&name);
    fs::rename(src, &dst)?;

    // metadata for restore
    let mut meta = File::create(quarantine_dir().join(format!("{name}.meta")))?;
    writeln!(meta, "original={}", src.display())?;

    Ok(dst)
}

fn restore_file(quarantined: &PathBuf) -> std::io::Result<()> {
    let meta_path = quarantined.with_extension("meta");
    let meta = fs::read_to_string(meta_path)?;
    let original = meta.trim_start_matches("original=");
    fs::rename(quarantined, original)?;
    Ok(())
}

fn encrypt_file(p: &PathBuf) -> std::io::Result<()> {
    let key = load_or_create_key();
    let cipher = Aes256Gcm::new_from_slice(&key).unwrap();

    let mut nonce = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce);

    let data = fs::read(p)?;
    let enc = cipher.encrypt(Nonce::from_slice(&nonce), data.as_ref()).unwrap();

    let mut out = nonce.to_vec();
    out.extend(enc);
    fs::write(p, out)?;
    Ok(())
}

fn decrypt_file(p: &PathBuf) -> std::io::Result<()> {
    let key = load_or_create_key();
    let cipher = Aes256Gcm::new_from_slice(&key).unwrap();

    let data = fs::read(p)?;
    if data.len() < 12 { return Ok(()); }
    let (nonce, enc) = data.split_at(12);
    let dec = cipher.decrypt(Nonce::from_slice(nonce), enc).unwrap();
    fs::write(p, dec)?;
    Ok(())
}

fn remove_file(p: &PathBuf) -> std::io::Result<()> {
    fs::remove_file(p)
}

/* ===================== SCAN ===================== */

fn scan_file(path: &PathBuf) -> Option<ScanResult> {
    let mut buf = Vec::new();
    BufReader::new(File::open(path).ok()?)
        .take(MAX_SCAN_BYTES as u64)
        .read_to_end(&mut buf).ok()?;

    let p = path.display().to_string();

    if buf.windows(EICAR.len()).any(|w| w == EICAR) {
        return Some(ScanResult {
            path: p,
            verdict: "EICAR test signature".into(),
            severity: Severity::Critical,
        });
    }

    let e = entropy(&buf);
    if e > 7.6 {
        let sev = if is_cache_path(&p) {
            Severity::Low
        } else {
            Severity::Suspicious
        };
        return Some(ScanResult {
            path: p,
            verdict: "High entropy (packed/obfuscated)".into(),
            severity: sev,
        });
    }

    None
}

/* ===================== ENGINE ===================== */

impl RandomwareApp {
    fn start_scan(&mut self) {
        let root = expand_path(&self.scanPath);
        let (tx, rx) = unbounded();
        self.rx = Some(rx);
        self.scanning = true;

        thread::spawn(move || {
            let start = Instant::now();
            let scanned = Arc::new(AtomicUsize::new(0));
            let total = Arc::new(AtomicUsize::new(0));
            let results: Arc<Mutex<Vec<ScanResult>>> = Arc::new(Mutex::new(Vec::new()));

            let files: Vec<PathBuf> = WalkDir::new(root)
                .into_iter()
                .filter_map(Result::ok)
                .filter(|e| e.file_type().is_file())
                .map(|e| e.path().to_path_buf())
                .collect();

            total.store(files.len(), Ordering::Relaxed);

            files.par_iter().for_each(|p| {
                scanned.fetch_add(1, Ordering::Relaxed);
                if let Some(r) = scan_file(p) {
                    results.lock().unwrap().push(r);
                }
                if scanned.load(Ordering::Relaxed) % 64 == 0 {
                    let _ = tx.send(UiState {
                        scanned: scanned.load(Ordering::Relaxed),
                        total: total.load(Ordering::Relaxed),
                        currentPath: p.display().to_string(),
                        startTime: start,
                        done: false,
                        results: results.lock().unwrap().clone(),
                    });
                }
            });

            let _ = tx.send(UiState {
                scanned: scanned.load(Ordering::Relaxed),
                total: total.load(Ordering::Relaxed),
                currentPath: "Done".into(),
                startTime: start,
                done: true,
                results: results.lock().unwrap().clone(),
            });
        });
    }
}

/* ===================== UI ===================== */

impl eframe::App for RandomwareApp {
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        if let Some(rx) = &self.rx {
            while let Ok(s) = rx.try_recv() {
                self.state = Some(s);
            }
        }

        egui::TopBottomPanel::top("menu").show(ctx, |ui| {
            ui.horizontal(|ui| {
                if ui.button("Scan").clicked() { self.view = View::Scan; }
                if ui.button("Results").clicked() { self.view = View::Results; }
            });
        });

        egui::CentralPanel::default().show(ctx, |ui| {
            match self.view {
                View::Scan => {
                    ui.heading("Scan");
                    ui.text_edit_singleline(&mut self.scanPath);
                    if ui.button("Start Scan").clicked() && !self.scanning {
                        self.start_scan();
                    }

                    if let Some(state) = &self.state {
                        let progress = if state.total == 0 { 0.0 }
                        else { state.scanned as f32 / state.total as f32 };

                        let elapsed = state.startTime.elapsed().as_secs_f64();
                        let rate = if elapsed > 0.0 { state.scanned as f64 / elapsed } else { 0.0 };
                        let remaining = if rate > 0.0 {
                            (state.total - state.scanned) as f64 / rate
                        } else { 0.0 };

                        ui.add_space(10.0);
                        ui.add(egui::ProgressBar::new(progress).show_percentage());
                        ui.label(format!("Files scanned: {} / {}", state.scanned, state.total));
                        ui.label(format!("Elapsed: {}", format_time(elapsed)));
                        ui.label(format!("ETA: {}", format_time(remaining)));
                        ui.label(format!("Current file:\n{}", state.currentPath));
                    }
                }

                View::Results => {
                    ui.heading("Results");
                    ui.text_edit_singleline(&mut self.search);

                    egui::ScrollArea::vertical().show(ui, |ui| {
                        if let Some(state) = &self.state {
                            for r in &state.results {
                                if !self.search.is_empty() && !r.path.contains(&self.search) {
                                    continue;
                                }

                                let color = match r.severity {
                                    Severity::Low => egui::Color32::YELLOW,
                                    Severity::Suspicious => egui::Color32::from_rgb(255,165,0),
                                    Severity::Critical => egui::Color32::RED,
                                };

                                ui.colored_label(color, &r.path);
                                ui.label(&r.verdict);

                                let p = PathBuf::from(&r.path);
                                ui.horizontal(|ui| {
                                    if ui.button("Quarantine").clicked() {
                                        let _ = quarantine_file(&p);
                                    }
                                    if ui.button("Restore").clicked() {
                                        let _ = restore_file(&p);
                                    }
                                    if ui.button("Encrypt").clicked() {
                                        let _ = encrypt_file(&p);
                                    }
                                    if ui.button("Decrypt").clicked() {
                                        let _ = decrypt_file(&p);
                                    }
                                    if ui.button("Remove").clicked() {
                                        self.confirm_remove = Some(r.path.clone());
                                    }
                                });
                                ui.separator();
                            }
                        }
                    });
                }
            }
        });

        // ===== Permanent delete confirmation (borrow-safe) =====
        let confirm_path = self.confirm_remove.clone();
        if let Some(p) = confirm_path {
            egui::Window::new("Permanent Removal")
                .collapsible(false)
                .show(ctx, |ui| {
                    ui.colored_label(
                        egui::Color32::RED,
                        "⚠ This will permanently delete the file."
                    );
                    ui.label(&p);
                    ui.horizontal(|ui| {
                        if ui.button("DELETE").clicked() {
                            let _ = remove_file(&PathBuf::from(&p));
                            self.confirm_remove = None;
                        }
                        if ui.button("Cancel").clicked() {
                            self.confirm_remove = None;
                        }
                    });
                });
        }

        ctx.request_repaint();
    }
}

fn main() -> eframe::Result<()> {
    eframe::run_native(
        "RANDOMWARE",
        eframe::NativeOptions::default(),
        Box::new(|_| Box::new(RandomwareApp::default())),
    )
}
