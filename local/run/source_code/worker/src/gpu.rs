//! NVIDIA GPU 硬件探测与实时遥测（经 nvidia-smi 无强耦合动态探测，跨平台安全降级）。

use std::process::Command;

#[derive(Debug, Clone, Default)]
pub struct GpuTelemetry {
    pub available: bool,
    pub name: String,
    pub utilization: f32,
    pub memory_used_mb: u64,
    pub memory_total_mb: u64,
    pub temp_c: i32,
}

pub fn probe_gpu_telemetry() -> GpuTelemetry {
    let Ok(output) = Command::new("nvidia-smi")
        .args([
            "--query-gpu=name,utilization.gpu,memory.used,memory.total,temperature.gpu",
            "--format=csv,noheader,nounits",
        ])
        .output()
    else {
        return GpuTelemetry::default();
    };
    if !output.status.success() {
        return GpuTelemetry::default();
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let Some(first_line) = text.lines().find(|l| !l.trim().is_empty()) else {
        return GpuTelemetry::default();
    };
    let parts: Vec<&str> = first_line.split(',').map(str::trim).collect();
    if parts.len() < 5 {
        return GpuTelemetry::default();
    }
    GpuTelemetry {
        available: true,
        name: parts[0].to_string(),
        utilization: parts[1].parse::<f32>().unwrap_or(0.0),
        memory_used_mb: parts[2].parse::<u64>().unwrap_or(0),
        memory_total_mb: parts[3].parse::<u64>().unwrap_or(0),
        temp_c: parts[4].parse::<i32>().unwrap_or(0),
    }
}
