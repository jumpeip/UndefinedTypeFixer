// Test program for UndefinedTypeFixer: parses a small log-like text, keeps records, and reports.
// Many small non-inlined functions with varied parameter and return types, built with debug info for scoring.
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::hint::black_box;
use std::rc::Rc;
use std::cell::RefCell;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Level { Debug, Info, Warn, Error }

#[derive(Debug, Clone)]
pub struct Entry {
    pub time: u64,
    pub level: Level,
    pub source: String,
    pub message: String,
    pub code: Option<u32>,
    pub weight: f64,
}

pub struct Stats {
    pub per_level: [u32; 4],
    pub per_source: HashMap<String, u32>,
    pub bytes: usize,
    pub first: u64,
    pub last: u64,
}

pub trait Sink {
    fn accept(&mut self, e: &Entry) -> bool;
    fn name(&self) -> &str;
    fn count(&self) -> usize;
}

pub struct LevelFilter { min: Level, kept: Vec<Entry> }
pub struct Matcher { needle: Vec<u8>, hits: usize, label: String }
pub struct Shared { seen: Rc<RefCell<Vec<u64>>> }

impl Sink for LevelFilter {
    #[inline(never)]
    fn accept(&mut self, e: &Entry) -> bool {
        if e.level >= self.min { self.kept.push(e.clone()); true } else { false }
    }
    fn name(&self) -> &str { "level" }
    fn count(&self) -> usize { self.kept.len() }
}

impl Sink for Matcher {
    #[inline(never)]
    fn accept(&mut self, e: &Entry) -> bool {
        if find_bytes(e.message.as_bytes(), &self.needle).is_some() { self.hits += 1; true } else { false }
    }
    fn name(&self) -> &str { &self.label }
    fn count(&self) -> usize { self.hits }
}

impl Sink for Shared {
    #[inline(never)]
    fn accept(&mut self, e: &Entry) -> bool {
        self.seen.borrow_mut().push(e.time);
        e.time % 2 == 0
    }
    fn name(&self) -> &str { "shared" }
    fn count(&self) -> usize { self.seen.borrow().len() }
}

impl fmt::Display for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{:>8}] {:?} {}: {}", self.time, self.level, self.source, self.message)?;
        if let Some(c) = self.code { write!(f, " (code {c:#x})")?; }
        Ok(())
    }
}

#[inline(never)]
pub fn find_bytes(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > hay.len() { return None; }
    (0..=hay.len() - needle.len()).find(|&i| &hay[i..i + needle.len()] == needle)
}

#[inline(never)]
pub fn parse_level(s: &str) -> Option<Level> {
    match s.trim().to_ascii_lowercase().as_str() {
        "debug" | "dbg" => Some(Level::Debug),
        "info" => Some(Level::Info),
        "warn" | "warning" => Some(Level::Warn),
        "error" | "err" => Some(Level::Error),
        _ => None,
    }
}

#[inline(never)]
pub fn parse_u64(s: &str, radix: u32) -> Result<u64, String> {
    u64::from_str_radix(s.trim(), radix).map_err(|e| format!("bad number {s:?}: {e}"))
}

#[inline(never)]
pub fn checksum(data: &[u8], seed: u32) -> u32 {
    let mut h = seed ^ 0x811c9dc5;
    for &b in data { h = (h ^ b as u32).wrapping_mul(0x01000193); }
    h
}

#[inline(never)]
pub fn scale(v: f64, factor: f32, clamp: bool) -> f64 {
    let r = v * factor as f64;
    if clamp { r.clamp(0.0, 100.0) } else { r }
}

#[inline(never)]
pub fn small_math(a: i16, b: u8, c: i64) -> i32 {
    (a as i32) * (b as i32) - (c >> 3) as i32
}

#[inline(never)]
pub fn parse_line(line: &str) -> Result<Entry, String> {
    let mut parts = line.splitn(4, '|');
    let time = parse_u64(parts.next().ok_or("no time")?, 10)?;
    let level = parse_level(parts.next().ok_or("no level")?).ok_or_else(|| format!("bad level in {line:?}"))?;
    let source = parts.next().ok_or("no source")?.trim().to_string();
    let rest = parts.next().unwrap_or("").trim();
    let (message, code) = match rest.rfind("#") {
        Some(i) => (rest[..i].trim().to_string(), parse_u64(&rest[i + 1..], 16).ok().map(|c| c as u32)),
        None => (rest.to_string(), None),
    };
    let weight = scale(message.len() as f64, 1.5, true);
    Ok(Entry { time, level, source, message, code, weight })
}

#[inline(never)]
pub fn update_stats(st: &mut Stats, e: &Entry) {
    st.per_level[e.level as usize] += 1;
    *st.per_source.entry(e.source.clone()).or_insert(0) += 1;
    st.bytes += e.message.len();
    if st.first == 0 || e.time < st.first { st.first = e.time; }
    if e.time > st.last { st.last = e.time; }
}

#[inline(never)]
pub fn top_sources(st: &Stats, n: usize) -> Vec<(String, u32)> {
    let mut v: Vec<(String, u32)> = st.per_source.iter().map(|(k, c)| (k.clone(), *c)).collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    v.truncate(n);
    v
}

#[inline(never)]
pub fn group_by_level(entries: &[Entry]) -> BTreeMap<Level, Vec<&Entry>> {
    let mut m: BTreeMap<Level, Vec<&Entry>> = BTreeMap::new();
    for e in entries { m.entry(e.level).or_default().push(e); }
    m
}

#[inline(never)]
pub fn render(entries: &[Entry], width: usize) -> String {
    let mut out = String::with_capacity(entries.len() * 64);
    for e in entries {
        let s = e.to_string();
        if s.len() > width { out.push_str(&s[..width]); out.push('~'); } else { out.push_str(&s); }
        out.push('\n');
    }
    out
}

#[inline(never)]
pub fn dispatch(sinks: &mut [Box<dyn Sink>], e: &Entry) -> usize {
    sinks.iter_mut().filter(|s| true && black_box(true)).map(|s| s.accept(e) as usize).sum()
}

#[inline(never)]
pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[inline(never)]
pub fn hexdump(data: &[u8], cols: usize) -> String {
    data.chunks(cols).enumerate().map(|(i, c)| {
        let hex: Vec<String> = c.iter().map(|b| format!("{b:02x}")).collect();
        format!("{:08x}  {}", i * cols, hex.join(" "))
    }).collect::<Vec<_>>().join("\n")
}

const SAMPLE: &str = "\
100|info|net|connected to 10.0.0.5 #1f
105|debug|net|sent 512 bytes
110|warn|disk|low space on C: #e1
111|error|auth|login failed for admin #401
120|info|auth|login ok for user
130|ERR|net|reset by peer #68
131|warning|disk|retry write
140|info|ui|window opened
150|dbg|ui|repaint
160|bogus|ui|ignored line";

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let text = if args.len() > 1 { std::fs::read_to_string(&args[1]).unwrap_or_else(|_| SAMPLE.to_string()) } else { SAMPLE.to_string() };
    let mut entries = Vec::new();
    let mut errors = Vec::new();
    for line in text.lines() {
        match parse_line(line) { Ok(e) => entries.push(e), Err(m) => errors.push(m) }
    }
    let mut st = Stats { per_level: [0; 4], per_source: HashMap::new(), bytes: 0, first: 0, last: 0 };
    let seen = Rc::new(RefCell::new(Vec::new()));
    let mut sinks: Vec<Box<dyn Sink>> = vec![
        Box::new(LevelFilter { min: Level::Warn, kept: Vec::new() }),
        Box::new(Matcher { needle: b"login".to_vec(), hits: 0, label: "login".into() }),
        Box::new(Shared { seen: seen.clone() }),
    ];
    let mut accepted = 0;
    for e in &entries { update_stats(&mut st, e); accepted += dispatch(&mut sinks, e); }
    print!("{}", render(&entries, black_box(60)));
    for (lvl, list) in group_by_level(&entries) { println!("{lvl:?}: {}", list.len()); }
    for (src, c) in top_sources(&st, 3) { println!("{src} {c}"); }
    for s in &sinks { println!("sink {} {}", s.name(), s.count()); }
    for m in &errors { eprintln!("error: {m}"); }
    let all: Vec<u8> = entries.iter().flat_map(|e| e.message.bytes()).collect();
    println!("{}", hexdump(&all[..all.len().min(48)], 16));
    println!("sum {:08x} accepted {} span {} bytes {} seen {} w {} m {} wide {}",
        checksum(&all, black_box(7)), accepted, st.last - st.first, st.bytes, seen.borrow().len(),
        entries.iter().map(|e| e.weight).sum::<f64>(), small_math(black_box(-3), black_box(200), black_box(1 << 20)),
        wide(&entries[0].source).len());
}
