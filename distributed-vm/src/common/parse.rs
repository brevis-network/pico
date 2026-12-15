use pico_perf::common::bench_program::{BenchProgram, PROGRAMS};

pub fn parse_program(s: &str) -> Result<BenchProgram, String> {
    PROGRAMS
        .iter()
        .copied()
        .find(|p| p.name == s)
        .ok_or_else(|| format!("unknown program: {}", s))
}

pub fn env_flag(name: &str) -> bool {
    std::env::var(name)
        .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
        .unwrap_or(false)
}

pub fn env_usize(name: &str) -> Option<usize> {
    std::env::var(name).ok().and_then(|s| s.parse().ok())
}
