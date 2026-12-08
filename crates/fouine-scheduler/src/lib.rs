#![forbid(unsafe_code)]

use std::{
    error::Error,
    fmt, fs, io,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use bumpalo::Bump;
use rayon::prelude::*;

use fouine_core::{DetMap, RepoPath};

/// Named resource profiles (`ADR-005 §3.3`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResourceProfile {
    CiFast,
    Balanced,
    LowResource,
    IdeBackground,
}

impl ResourceProfile {
    pub fn parse(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "ci-fast" => Some(Self::CiFast),
            "balanced" => Some(Self::Balanced),
            "low-resource" => Some(Self::LowResource),
            "ide-background" => Some(Self::IdeBackground),
            _ => None,
        }
    }
}

/// Four-band deterministic memory backpressure controller (`ADR-005 §4`).
/// Never truncates taint paths — only evicts warm entries or reduces parallelism.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BackpressureBand {
    Normal,
    EvictWarm,
    ThrottleTasks,
    SingleThreadSpill,
}

#[derive(Debug)]
pub struct BackpressureController {
    max_memory_bytes: u64,
    tracked_bytes: AtomicU64,
    force_spill: bool,
}

impl BackpressureController {
    pub fn new(max_memory_bytes: u64) -> Self {
        Self {
            max_memory_bytes: max_memory_bytes.max(1),
            tracked_bytes: AtomicU64::new(0),
            force_spill: false,
        }
    }

    pub fn forced_spill(max_memory_bytes: u64) -> Self {
        Self {
            max_memory_bytes: max_memory_bytes.max(1),
            tracked_bytes: AtomicU64::new(max_memory_bytes),
            force_spill: true,
        }
    }

    pub fn add_bytes(&self, bytes: u64) {
        self.tracked_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn sub_bytes(&self, bytes: u64) {
        let mut cur = self.tracked_bytes.load(Ordering::Relaxed);
        while self
            .tracked_bytes
            .compare_exchange_weak(
                cur,
                cur.saturating_sub(bytes),
                Ordering::Relaxed,
                Ordering::Relaxed,
            )
            .is_err()
        {
            cur = self.tracked_bytes.load(Ordering::Relaxed);
        }
    }

    pub fn live_bytes(&self) -> u64 {
        self.tracked_bytes.load(Ordering::Relaxed)
    }

    pub fn band(&self) -> BackpressureBand {
        if self.force_spill {
            return BackpressureBand::SingleThreadSpill;
        }
        let pct = (u128::from(self.live_bytes()) * 100) / u128::from(self.max_memory_bytes);
        if pct < 75 {
            BackpressureBand::Normal
        } else if pct < 85 {
            BackpressureBand::EvictWarm
        } else if pct < 92 {
            BackpressureBand::ThrottleTasks
        } else {
            BackpressureBand::SingleThreadSpill
        }
    }

    pub fn effective_jobs(&self, configured_jobs: usize) -> usize {
        match self.band() {
            BackpressureBand::Normal | BackpressureBand::EvictWarm => configured_jobs.max(1),
            BackpressureBand::ThrottleTasks => (configured_jobs / 4).max(1),
            BackpressureBand::SingleThreadSpill => 1,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResourceBudget {
    pub jobs: usize,
    pub max_memory_bytes: Option<u64>,
}

impl ResourceBudget {
    pub fn detect() -> Result<Self, BudgetError> {
        let cpu_max = read_cgroup_file("/sys/fs/cgroup/cpu.max")?;
        let memory_max = read_cgroup_file("/sys/fs/cgroup/memory.max")?;
        // Fallback to cgroup v1 if v2 files are absent.
        let v1_quota = read_cgroup_file("/sys/fs/cgroup/cpu/cpu.cfs_quota_us")?;
        let v1_period = read_cgroup_file("/sys/fs/cgroup/cpu/cpu.cfs_period_us")?;
        let v1_mem = read_cgroup_file("/sys/fs/cgroup/memory/memory.limit_in_bytes")?;

        let available = std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1);

        let effective_cpu = cpu_max.or_else(|| match (v1_quota, v1_period) {
            (Some(q), Some(p)) if !q.trim().starts_with('-') => {
                Some(format!("{} {}", q.trim(), p.trim()))
            }
            _ => None,
        });
        let effective_mem = memory_max.or(v1_mem);

        Self::from_limits(
            available,
            effective_cpu.as_deref(),
            effective_mem.as_deref(),
        )
    }

    pub fn apply_profile(self, profile: ResourceProfile) -> Self {
        match profile {
            ResourceProfile::CiFast => self,
            ResourceProfile::Balanced => Self {
                jobs: self.jobs.max(1),
                max_memory_bytes: Some(
                    self.max_memory_bytes
                        .map_or(4 * 1024 * 1024 * 1024, |m| m.min(4 * 1024 * 1024 * 1024)),
                ),
            },
            ResourceProfile::LowResource => Self {
                jobs: self.jobs.clamp(1, 2),
                max_memory_bytes: Some(
                    self.max_memory_bytes
                        .map_or(768 * 1024 * 1024, |m| m.min(768 * 1024 * 1024)),
                ),
            },
            ResourceProfile::IdeBackground => Self {
                jobs: (self.jobs / 4).clamp(1, 4),
                max_memory_bytes: Some(
                    self.max_memory_bytes
                        .map_or(512 * 1024 * 1024, |m| m.min(512 * 1024 * 1024)),
                ),
            },
        }
    }

    pub fn from_limits(
        available_cpus: usize,
        cpu_max: Option<&str>,
        memory_max: Option<&str>,
    ) -> Result<Self, BudgetError> {
        let available_cpus = available_cpus.max(1);
        let quota_cpus = cpu_max.map(parse_cpu_max).transpose()?;
        let memory_limit = memory_max.map(parse_memory_max).transpose()?.flatten();
        let max_memory_bytes = memory_limit.map(|limit| ((u128::from(limit) * 80) / 100) as u64);
        Ok(Self {
            jobs: quota_cpus.map_or(available_cpus, |quota| available_cpus.min(quota)),
            max_memory_bytes,
        })
    }
}

/// Parses human memory strings like `512M`, `4G`, `1024K`, or raw bytes.
pub fn parse_memory_size(raw: &str) -> Result<u64, BudgetError> {
    let s = raw.trim().to_ascii_uppercase();
    if let Some(num) = s.strip_suffix("GIB").or_else(|| s.strip_suffix('G')) {
        let n: u64 = num
            .trim()
            .parse()
            .map_err(|_| BudgetError::InvalidMemoryLimit)?;
        return Ok(n.saturating_mul(1024 * 1024 * 1024));
    }
    if let Some(num) = s.strip_suffix("MIB").or_else(|| s.strip_suffix('M')) {
        let n: u64 = num
            .trim()
            .parse()
            .map_err(|_| BudgetError::InvalidMemoryLimit)?;
        return Ok(n.saturating_mul(1024 * 1024));
    }
    if let Some(num) = s.strip_suffix("KIB").or_else(|| s.strip_suffix('K')) {
        let n: u64 = num
            .trim()
            .parse()
            .map_err(|_| BudgetError::InvalidMemoryLimit)?;
        return Ok(n.saturating_mul(1024));
    }
    s.parse::<u64>()
        .map_err(|_| BudgetError::InvalidMemoryLimit)
}

/// One LPT-scheduled work unit (`file_bytes * cost_weight` descending, `ADR-005 §1`).
#[derive(Clone, Debug)]
pub struct WorkItem<T> {
    pub path: RepoPath,
    pub estimated_cost: u64,
    pub payload: T,
}

/// Runs Stage 1 extraction items using Longest-Processing-Time-First (LPT) scheduling on a
/// bounded `rayon` pool with per-worker reusable `bumpalo::Bump` scratch arenas, returning
/// outputs strictly keyed in canonical `RepoPath` order regardless of completion order!
pub fn run_lpt_stage1<T, R, F>(
    mut items: Vec<WorkItem<T>>,
    budget: ResourceBudget,
    backpressure: &Arc<BackpressureController>,
    work_fn: F,
) -> DetMap<RepoPath, R>
where
    T: Send + Sync,
    R: Send,
    F: Fn(&RepoPath, &T, &mut Bump) -> R + Send + Sync,
{
    // LPT: largest estimated_cost first, tie-broken deterministically by RepoPath.
    items.sort_by(|a, b| {
        b.estimated_cost
            .cmp(&a.estimated_cost)
            .then_with(|| a.path.cmp(&b.path))
    });

    let effective_jobs = backpressure.effective_jobs(budget.jobs);
    if effective_jobs <= 1 || items.len() <= 1 {
        let mut arena = Bump::with_capacity(256 * 1024);
        let mut out = DetMap::new();
        for item in &items {
            let res = work_fn(&item.path, &item.payload, &mut arena);
            arena.reset();
            out.insert(item.path.clone(), res);
        }
        return out;
    }

    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(effective_jobs)
        .build()
        .expect("rayon thread pool builds");

    let results: Vec<(RepoPath, R)> = pool.install(|| {
        items
            .par_iter()
            .map_init(
                || Bump::with_capacity(256 * 1024),
                |arena, item| {
                    let res = work_fn(&item.path, &item.payload, arena);
                    arena.reset();
                    (item.path.clone(), res)
                },
            )
            .collect()
    });

    results.into_iter().collect()
}

fn read_cgroup_file(path: &str) -> Result<Option<String>, BudgetError> {
    match fs::read_to_string(path) {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(BudgetError::Io(error)),
    }
}

fn parse_cpu_max(value: &str) -> Result<usize, BudgetError> {
    let mut fields = value.split_ascii_whitespace();
    let quota = fields.next().ok_or(BudgetError::InvalidCpuLimit)?;
    let period = fields.next().ok_or(BudgetError::InvalidCpuLimit)?;
    if fields.next().is_some() {
        return Err(BudgetError::InvalidCpuLimit);
    }
    if quota == "max" {
        return Ok(usize::MAX);
    }

    let quota = quota
        .parse::<u64>()
        .map_err(|_| BudgetError::InvalidCpuLimit)?;
    let period = period
        .parse::<u64>()
        .map_err(|_| BudgetError::InvalidCpuLimit)?;
    if quota == 0 || period == 0 {
        return Err(BudgetError::InvalidCpuLimit);
    }
    let cpus = quota / period + u64::from(quota % period != 0);
    usize::try_from(cpus.max(1)).map_err(|_| BudgetError::InvalidCpuLimit)
}

fn parse_memory_max(value: &str) -> Result<Option<u64>, BudgetError> {
    let value = value.trim();
    if value == "max" {
        return Ok(None);
    }
    value
        .parse::<u64>()
        .map(Some)
        .map_err(|_| BudgetError::InvalidMemoryLimit)
}

#[derive(Debug)]
pub enum BudgetError {
    Io(io::Error),
    InvalidCpuLimit,
    InvalidMemoryLimit,
}

impl fmt::Display for BudgetError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "failed to read cgroup resource limit: {error}"),
            Self::InvalidCpuLimit => formatter.write_str("invalid cgroup v2 cpu.max value"),
            Self::InvalidMemoryLimit => formatter.write_str("invalid cgroup v2 memory.max value"),
        }
    }
}

impl Error for BudgetError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::InvalidCpuLimit | Self::InvalidMemoryLimit => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_quota_rounds_up_and_respects_the_host_limit() {
        let budget = ResourceBudget::from_limits(16, Some("150000 100000"), None).unwrap();
        assert_eq!(budget.jobs, 2);
        let budget = ResourceBudget::from_limits(1, Some("80000 100000"), None).unwrap();
        assert_eq!(budget.jobs, 1);
    }

    #[test]
    fn backpressure_bands_and_lpt_parallel_determinism() {
        let bp = Arc::new(BackpressureController::new(1000));
        assert_eq!(bp.band(), BackpressureBand::Normal);
        bp.add_bytes(800);
        assert_eq!(bp.band(), BackpressureBand::EvictWarm);
        bp.add_bytes(80);
        assert_eq!(bp.band(), BackpressureBand::ThrottleTasks);
        bp.add_bytes(70);
        assert_eq!(bp.band(), BackpressureBand::SingleThreadSpill);
        assert_eq!(bp.effective_jobs(8), 1);

        let items: Vec<WorkItem<usize>> = (0..16)
            .map(|i| WorkItem {
                path: RepoPath::new(format!("src/file_{i:02}.java")).unwrap(),
                estimated_cost: (i as u64) * 100,
                payload: i,
            })
            .collect();

        let r1 = run_lpt_stage1(
            items.clone(),
            ResourceBudget {
                jobs: 1,
                max_memory_bytes: Some(512 * 1024 * 1024),
            },
            &Arc::new(BackpressureController::forced_spill(512 * 1024 * 1024)),
            |_, &v, _| v * 2,
        );
        let r8 = run_lpt_stage1(
            items,
            ResourceBudget {
                jobs: 8,
                max_memory_bytes: Some(4 * 1024 * 1024 * 1024),
            },
            &Arc::new(BackpressureController::new(4 * 1024 * 1024 * 1024)),
            |_, &v, _| v * 2,
        );
        assert_eq!(r1, r8);
    }
}
