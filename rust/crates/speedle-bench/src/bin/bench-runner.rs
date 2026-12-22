//! Go-vs-Rust benchmark runner.
//!
//! ```text
//! bench-runner compare [--quick] [--rounds R] [--md-out FILE] [--json-out FILE]
//! bench-runner rust --workload FILE --kind KIND --iters N [--threads T] [--dir DIR]
//! bench-runner http --url BASE --kind KIND --workload FILE --iters N [--concurrency C]
//! bench-runner workload --preset PRESET --out FILE
//! ```
//!
//! `compare` builds the Go reference (`goref`, `speedle-pms`, `speedle-ads`)
//! into a temp dir and the Rust `speedle-bins` with this binary's profile, then
//! runs every benchmark for both implementations on the same workload files,
//! alternating Go and Rust for `R` rounds and reporting the median-throughput
//! round. In-process kinds run in a fresh process per measurement
//! (`goref bench` vs `bench-runner rust`). Server kinds start each server
//! and drive it with the same Rust HTTP client.

use anyhow::{bail, Context, Result};
use serde::Serialize;
use speedle_bench::harness::{cargo_build_bins, go_build, repo_root, Server, GO_ADS, GO_PMS, GO_REF};
use speedle_bench::rustref;
use speedle_bench::stats::{summarize, Stats};
use speedle_bench::workload::{generate, Spec, Workload};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Minimal `--key value` / `--flag` argument parser (no clap in this crate).
struct Args {
    cmd: String,
    kv: HashMap<String, String>,
}

impl Args {
    fn parse() -> Result<Self> {
        let mut it = std::env::args().skip(1).peekable();
        let cmd = it.next().unwrap_or_else(|| "help".into());
        let mut kv = HashMap::new();
        while let Some(a) = it.next() {
            let key = a.strip_prefix("--").with_context(|| format!("unexpected argument {a}"))?;
            let val = match it.peek() {
                Some(v) if !v.starts_with("--") => it.next().unwrap(),
                _ => "true".into(),
            };
            kv.insert(key.to_owned(), val);
        }
        Ok(Self { cmd, kv })
    }
    fn get(&self, k: &str) -> Option<&str> {
        self.kv.get(k).map(String::as_str)
    }
    fn req(&self, k: &str) -> Result<&str> {
        self.get(k).with_context(|| format!("missing --{k}"))
    }
    fn num(&self, k: &str, default: usize) -> Result<usize> {
        self.get(k).map_or(Ok(default), |v| v.parse().with_context(|| format!("--{k}")))
    }
    fn flag(&self, k: &str) -> bool {
        self.get(k) == Some("true")
    }
}

fn main() -> Result<()> {
    let args = Args::parse()?;
    match args.cmd.as_str() {
        "rust" => {
            let w = read_workload(Path::new(args.req("workload")?))?;
            let dir = args.get("dir").map_or_else(std::env::temp_dir, PathBuf::from);
            let st = rustref::bench(args.req("kind")?, &w, args.num("iters", 1000)?, args.num("threads", 1)?, &dir)?;
            println!("{}", serde_json::to_string(&st)?);
        }
        "http" => {
            let w = read_workload(Path::new(args.req("workload")?))?;
            let st = http_bench(args.req("url")?, args.req("kind")?, &w, args.num("iters", 1000)?, args.num("concurrency", 1)?)?;
            println!("{}", serde_json::to_string(&st)?);
        }
        "workload" => {
            let spec = preset(args.req("preset")?)?;
            std::fs::write(args.req("out")?, serde_json::to_vec(&generate(&spec))?)?;
        }
        "compare" => compare(&args)?,
        _ => {
            eprintln!("usage: bench-runner compare|rust|http|workload (see source header)");
            std::process::exit(2);
        }
    }
    Ok(())
}

fn read_workload(path: &Path) -> Result<Workload> {
    serde_json::from_slice(&std::fs::read(path)?).with_context(|| format!("decode {}", path.display()))
}

fn preset(name: &str) -> Result<Spec> {
    let d = Spec::default();
    Ok(match name {
        // 3.1k SPDL statements of every shape the generator emits.
        "parse" => Spec { cases: 0, new_policies: 0, ..d },
        // 1k slots -> 1.6k policies, 1.5k role policies, 10 users/role.
        "eval" => d,
        // 10k slots -> 16k policies, 15k role policies.
        "eval-large" => Spec { policies: 10_000, ..d },
        // Small store for file-store and PMS operations (read/write whole file).
        "store" => Spec { policies: 200, cases: 0, ..d },
        other => bail!("unknown preset {other}"),
    })
}

// ---------------------------------------------------------------- HTTP driver

/// Drive a running server with `concurrency` client tasks over keep-alive
/// connections, timing every request. Any non-2xx response aborts the run.
fn http_bench(base: &str, kind: &str, w: &Workload, iters: usize, concurrency: usize) -> Result<Stats> {
    let base = base.trim_end_matches('/').to_owned();
    // (method, url, body) per request index, built before timing.
    let reqs: Vec<(reqwest::Method, String, Option<String>)> = match kind {
        "ads-is-allowed" => w
            .cases
            .iter()
            .map(|c| Ok((reqwest::Method::POST, format!("{base}/authz-check/v1/is-allowed"), Some(rest_context(c)?))))
            .collect::<Result<_>>()?,
        "pms-get-policy" => w
            .policy_ids
            .iter()
            .map(|id| (reqwest::Method::GET, format!("{base}/policy-mgmt/v1/service/{}/policy/{id}", w.service), None))
            .collect(),
        "pms-list-policies" => vec![(reqwest::Method::GET, format!("{base}/policy-mgmt/v1/service/{}/policy", w.service), None)],
        "pms-create-policy" => w
            .new_policies
            .iter()
            .map(|p| Ok((reqwest::Method::POST, format!("{base}/policy-mgmt/v1/service/{}/policy", w.service), Some(serde_json::to_string(p)?))))
            .collect::<Result<_>>()?,
        other => bail!("unknown http kind {other}"),
    };
    if reqs.is_empty() {
        bail!("workload has no requests for {kind}");
    }
    let reqs = Arc::new(reqs);
    let concurrency = concurrency.max(1);
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(concurrency.min(4)).enable_all().build()?;
    let client = reqwest::Client::builder().pool_max_idle_per_host(concurrency).timeout(Duration::from_secs(30)).build()?;
    let send = |client: reqwest::Client, reqs: Arc<Vec<(reqwest::Method, String, Option<String>)>>, i: usize| async move {
        let (m, url, body) = &reqs[i % reqs.len()];
        let mut rb = client.request(m.clone(), url);
        if let Some(b) = body {
            rb = rb.header("Content-Type", "application/json").body(b.clone());
        }
        let r = rb.send().await?;
        let status = r.status();
        let bytes = r.bytes().await?;
        if !status.is_success() {
            bail!("{m} {url}: {status} {}", String::from_utf8_lossy(&bytes));
        }
        Ok(())
    };
    rt.block_on(async {
        // Warm up connections and server caches.
        for i in 0..(iters / 10).clamp(concurrency, 1000) {
            send(client.clone(), reqs.clone(), i).await?;
        }
        let start = Instant::now();
        let tasks: Vec<_> = (0..concurrency)
            .map(|t| {
                let (client, reqs) = (client.clone(), reqs.clone());
                tokio::spawn(async move {
                    let mut lat = Vec::with_capacity(iters / concurrency + 1);
                    let mut i = t;
                    while i < iters {
                        let s = Instant::now();
                        send(client.clone(), reqs.clone(), i).await?;
                        lat.push(s.elapsed().as_nanos() as i64);
                        i += concurrency;
                    }
                    Ok::<_, anyhow::Error>(lat)
                })
            })
            .collect();
        let mut lat = Vec::with_capacity(iters);
        for t in tasks {
            lat.extend(t.await??);
        }
        Ok(summarize(lat, concurrency, start.elapsed()))
    })
}

/// Encode a request context in the ADS REST wire format, where attributes are
/// a typed list (`[{"name","type","value"}]`) instead of a map.
fn rest_context(c: &speedle_api::ads::RequestContext) -> Result<String> {
    use serde_json::Value;
    let attributes: Vec<Value> = c
        .attributes
        .iter()
        .map(|(name, value)| {
            let ty = match value {
                Value::Number(_) => "numeric",
                Value::Bool(_) => "bool",
                Value::Array(a) => match a.first() {
                    Some(Value::Number(_)) => "numeric",
                    Some(Value::Bool(_)) => "bool",
                    _ => "string",
                },
                _ => "string",
            };
            serde_json::json!({ "name": name, "type": ty, "value": value })
        })
        .collect();
    let mut v = serde_json::to_value(c)?;
    v["attributes"] = Value::Array(attributes);
    Ok(v.to_string())
}

// ------------------------------------------------------------------- compare

#[derive(Debug, Clone, Serialize)]
struct Bench {
    name: String,
    group: &'static str,
    description: String,
    workload: &'static str,
    kind: &'static str,
    iters: usize,
    threads: usize,
    /// None: in-process (`goref bench` / `bench-runner rust`); Some: server binary.
    server: Option<&'static str>,
}

#[derive(Debug, Serialize)]
struct Outcome {
    bench: Bench,
    go_rounds: Vec<Stats>,
    rust_rounds: Vec<Stats>,
    go: Stats,
    rust: Stats,
}

fn benches(quick: bool, cores: usize) -> Vec<Bench> {
    let s = |n: usize| if quick { (n / 20).max(50) } else { n };
    let b = |name: &str, group, description: &str, workload, kind, iters, threads, server| Bench {
        name: name.into(),
        group,
        description: description.into(),
        workload,
        kind,
        iters: s(iters),
        threads,
        server,
    };
    vec![
        b("spdl-parse", "SPDL parsing", "ParsePolicy/ParseRolePolicy over 3,100 generated statements", "parse", "parse", 300_000, 1, None),
        b("ads-eval-1k-t1", "ADS evaluation (in-process)", "IsAllowed, 1.6k policies + 1.5k role policies, 1 thread", "eval", "eval", 2_000_000, 1, None),
        b(
            &format!("ads-eval-1k-t{cores}"),
            "ADS evaluation (in-process)",
            &format!("IsAllowed, same store, {cores} threads"),
            "eval",
            "eval",
            8_000_000,
            cores,
            None,
        ),
        b("ads-eval-10k-t1", "ADS evaluation (in-process)", "IsAllowed, 16k policies + 15k role policies, 1 thread", "eval-large", "eval", 1_000_000, 1, None),
        b("store-get", "File store", "GetPolicy by ID, JSON file with 320 policies + 300 role policies", "store", "store-get", 5_000, 1, None),
        b("store-list", "File store", "ListAllPolicies, same file", "store", "store-list", 5_000, 1, None),
        b("store-create", "File store", "CreatePolicy (read-modify-write whole file)", "store", "store-create", 2_000, 1, None),
        b("store-delete", "File store", "DeletePolicy by ID (read-modify-write whole file)", "store", "store-delete", 320, 1, None),
        b("pms-rest-get", "PMS REST (server)", "GET /service/bench/policy/{id}, 1 client", "store", "pms-get-policy", 10_000, 1, Some("speedle-pms")),
        b("pms-rest-list", "PMS REST (server)", "GET /service/bench/policy, 1 client", "store", "pms-list-policies", 5_000, 1, Some("speedle-pms")),
        b("pms-rest-create", "PMS REST (server)", "POST /service/bench/policy, 1 client", "store", "pms-create-policy", 2_000, 1, Some("speedle-pms")),
        b("ads-rest-c1", "ADS REST (server)", "POST /authz-check/v1/is-allowed, 1k store, 1 client", "eval", "ads-is-allowed", 30_000, 1, Some("speedle-ads")),
        b("ads-rest-c16", "ADS REST (server)", "POST /authz-check/v1/is-allowed, 1k store, 16 clients", "eval", "ads-is-allowed", 200_000, 16, Some("speedle-ads")),
    ]
}

fn parse_stats(out: std::process::Output, what: &str) -> Result<Stats> {
    if !out.status.success() {
        bail!("{what} failed: {}", String::from_utf8_lossy(&out.stderr));
    }
    serde_json::from_slice(&out.stdout).with_context(|| format!("decode {what} stats"))
}

struct Env {
    tmp: tempfile::TempDir,
    go_dir: PathBuf,
    rust_dir: PathBuf,
    workloads: HashMap<&'static str, (PathBuf, Workload)>,
}

impl Env {
    fn workload_path(&self, name: &str) -> &Path {
        &self.workloads[name].0
    }
}

/// Run one measurement. `go` selects the implementation.
fn measure(env: &Env, b: &Bench, go: bool, round: usize) -> Result<Stats> {
    let wpath = env.workload_path(b.workload);
    let scratch = env.tmp.path().join(format!("scratch-{}-{}-{round}", b.name, if go { "go" } else { "rust" }));
    std::fs::create_dir_all(&scratch)?;
    let (iters, threads) = (b.iters.to_string(), b.threads.to_string());
    let Some(server) = b.server else {
        let mut cmd = if go {
            let mut c = Command::new(env.go_dir.join("goref"));
            c.arg("bench");
            c
        } else {
            let mut c = Command::new(std::env::current_exe()?);
            c.arg("rust");
            c
        };
        cmd.args(["--workload", wpath.to_str().unwrap(), "--kind", b.kind, "--iters", &iters, "--threads", &threads, "--dir"]);
        cmd.arg(&scratch);
        return parse_stats(cmd.output()?, &b.name);
    };
    // Server benchmark: fresh store file seeded from the workload.
    let store = scratch.join("store.json");
    rustref::write_store(&store, &env.workloads[b.workload].1.store)?;
    let bin = if go { env.go_dir.join(server) } else { env.rust_dir.join(server) };
    let args = ["--insecure=true", "--store-type", "file", "--filestore-loc", store.to_str().unwrap()];
    let srv = Server::start(server, &bin, &args, &scratch.join("server.log"))?;
    // Let the ADS finish its initial load before timing.
    std::thread::sleep(Duration::from_millis(300));
    let out = Command::new(std::env::current_exe()?)
        .args(["http", "--url", &srv.url(""), "--kind", b.kind, "--workload", wpath.to_str().unwrap()])
        .args(["--iters", &iters, "--concurrency", &threads])
        .output()?;
    drop(srv);
    parse_stats(out, &b.name)
}

fn median(rounds: &[Stats]) -> Stats {
    let mut v = rounds.to_vec();
    v.sort_by(|a, b| a.ops_per_sec.total_cmp(&b.ops_per_sec));
    v[v.len() / 2].clone()
}

fn fmt_ns(ns: i64) -> String {
    let ns = ns as f64;
    if ns < 10_000.0 {
        format!("{ns:.0} ns")
    } else if ns < 10_000_000.0 {
        format!("{:.1} µs", ns / 1e3)
    } else {
        format!("{:.2} ms", ns / 1e6)
    }
}

fn fmt_ops(v: f64) -> String {
    let s = format!("{v:.0}");
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn sh(cmd: &str, args: &[&str]) -> String {
    Command::new(cmd)
        .args(args)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .unwrap_or_else(|| "unknown".into())
}

fn machine() -> Vec<(&'static str, String)> {
    let (cpu, mem) = if cfg!(target_os = "macos") {
        let mem = sh("sysctl", &["-n", "hw.memsize"]).parse::<u64>().map_or("unknown".into(), |b| format!("{} GiB", b >> 30));
        (sh("sysctl", &["-n", "machdep.cpu.brand_string"]), mem)
    } else {
        let cpu = std::fs::read_to_string("/proc/cpuinfo")
            .ok()
            .and_then(|s| s.lines().find(|l| l.starts_with("model name")).map(|l| l.split(':').nth(1).unwrap_or("").trim().to_owned()))
            .unwrap_or_else(|| "unknown".into());
        (cpu, "see /proc/meminfo".into())
    };
    vec![
        ("CPU", cpu),
        ("Logical CPUs", std::thread::available_parallelism().map_or(0, |n| n.get()).to_string()),
        ("Memory", mem),
        ("OS", format!("{} {}", sh("uname", &["-sr"]), sh("uname", &["-m"]))),
        ("Go", sh("go", &["version"])),
        ("Rust", sh("rustc", &["--version"])),
        ("Git commit", sh("git", &["-C", repo_root().to_str().unwrap(), "rev-parse", "--short", "HEAD"])),
    ]
}

fn render(outcomes: &[Outcome], rounds: usize, quick: bool) -> String {
    let mut md = String::new();
    md.push_str("| Machine | |\n|---|---|\n");
    for (k, v) in machine() {
        md.push_str(&format!("| {k} | {v} |\n"));
    }
    md.push_str(&format!(
        "\nMode: {}; {rounds} alternating Go/Rust rounds per benchmark, median-throughput round shown.\n\n",
        if quick { "quick (1/20 iterations)" } else { "full" }
    ));
    let mut group = "";
    for o in outcomes {
        if o.bench.group != group {
            group = o.bench.group;
            md.push_str(&format!(
                "\n#### {group}\n\n| Benchmark | Impl | ops/s | p50 | p95 | p99 | mean | Rust/Go throughput |\n|---|---|---:|---:|---:|---:|---:|---:|\n"
            ));
        }
        let ratio = o.rust.ops_per_sec / o.go.ops_per_sec;
        for (imp, st) in [("Go", &o.go), ("Rust", &o.rust)] {
            md.push_str(&format!(
                "| {} | {imp} | {} | {} | {} | {} | {} | {} |\n",
                if imp == "Go" { format!("`{}` ({} ops, {} thr)", o.bench.name, o.bench.iters, o.bench.threads) } else { String::new() },
                fmt_ops(st.ops_per_sec),
                fmt_ns(st.p50_ns),
                fmt_ns(st.p95_ns),
                fmt_ns(st.p99_ns),
                fmt_ns(st.mean_ns),
                if imp == "Rust" { format!("**{ratio:.2}x**") } else { String::new() },
            ));
        }
    }
    md.push_str("\nWorkloads:\n\n");
    let mut seen = std::collections::BTreeSet::new();
    for o in outcomes {
        if seen.insert(o.bench.name.clone()) {
            md.push_str(&format!("- `{}`: {}\n", o.bench.name, o.bench.description));
        }
    }
    md
}

fn compare(args: &Args) -> Result<()> {
    let quick = args.flag("quick");
    let rounds = args.num("rounds", 3)?.max(1);
    let only: Option<Vec<String>> = args.get("only").map(|s| s.split(',').map(String::from).collect());
    let cores = std::thread::available_parallelism().map_or(4, |n| n.get());
    let tmp = tempfile::Builder::new().prefix("speedle-bench-").tempdir()?;
    let go_dir = tmp.path().join("go");
    std::fs::create_dir_all(&go_dir)?;
    eprintln!("building Go reference into {}", go_dir.display());
    go_build(&go_dir, &[GO_REF, GO_PMS, GO_ADS])?;
    eprintln!("building Rust speedle-bins");
    let rust_dir = cargo_build_bins()?;
    let mut workloads = HashMap::new();
    for name in ["parse", "eval", "eval-large", "store"] {
        let w = generate(&preset(name)?);
        let path = tmp.path().join(format!("workload-{name}.json"));
        std::fs::write(&path, serde_json::to_vec(&w)?)?;
        eprintln!(
            "workload {name}: {} policies, {} role policies, {} cases, {} statements",
            w.store.services[0].policies.len(),
            w.store.services[0].role_policies.len(),
            w.cases.len(),
            w.parse.len()
        );
        workloads.insert(name, (path, w));
    }
    let env = Env { tmp, go_dir, rust_dir, workloads };
    let mut outcomes = Vec::new();
    for b in benches(quick, cores) {
        if only.as_ref().is_some_and(|o| !o.contains(&b.name)) {
            continue;
        }
        let (mut go_rounds, mut rust_rounds) = (Vec::new(), Vec::new());
        for r in 0..rounds {
            // Alternate which side goes first to spread thermal/turbo effects.
            for go in if r % 2 == 0 { [true, false] } else { [false, true] } {
                let st = measure(&env, &b, go, r)?;
                eprintln!(
                    "{:<18} {:<4} round {r}: {:>12} ops/s  p50 {:>9}  p99 {:>9}",
                    b.name,
                    if go { "go" } else { "rust" },
                    fmt_ops(st.ops_per_sec),
                    fmt_ns(st.p50_ns),
                    fmt_ns(st.p99_ns)
                );
                if go { &mut go_rounds } else { &mut rust_rounds }.push(st);
            }
        }
        outcomes.push(Outcome { go: median(&go_rounds), rust: median(&rust_rounds), bench: b, go_rounds, rust_rounds });
    }
    let md = render(&outcomes, rounds, quick);
    println!("{md}");
    if let Some(p) = args.get("md-out") {
        std::fs::write(p, &md)?;
    }
    if let Some(p) = args.get("json-out") {
        std::fs::write(p, serde_json::to_vec_pretty(&outcomes)?)?;
    }
    Ok(())
}
