"""Shared, deterministic Docker CPU, memory, and network metrics calculation."""


def calculate_docker_metrics(stats):
    cpu_stats = stats.get("cpu_stats", {})
    precpu_stats = stats.get("precpu_stats", {})
    cpu_usage = cpu_stats.get("cpu_usage", {})
    precpu_usage = precpu_stats.get("cpu_usage", {})
    cpu_delta = cpu_usage.get("total_usage", 0) - precpu_usage.get("total_usage", 0)
    system_delta = (
        cpu_stats.get("system_cpu_usage", 0)
        - precpu_stats.get("system_cpu_usage", 0)
    )
    online_cpus = (
        cpu_stats.get("online_cpus")
        or len(cpu_usage.get("percpu_usage") or [])
        or 1
    )
    cpu_percent = (
        (cpu_delta / system_delta) * online_cpus * 100.0
        if cpu_delta > 0 and system_delta > 0
        else 0.0
    )

    memory_stats = stats.get("memory_stats", {})
    memory_usage = max(
        0,
        memory_stats.get("usage", 0) - memory_stats.get("stats", {}).get("cache", 0),
    )
    memory_limit = memory_stats.get("limit", 0)
    memory_percent = (
        memory_usage / memory_limit * 100.0 if memory_limit else 0.0
    )

    networks = stats.get("networks", {}) or {}
    return {
        "cpu_percent": round(cpu_percent, 2),
        "memory_usage_bytes": memory_usage,
        "memory_limit_bytes": memory_limit,
        "memory_percent": round(memory_percent, 2),
        "network_rx_bytes": sum(
            interface.get("rx_bytes", 0) for interface in networks.values()
        ),
        "network_tx_bytes": sum(
            interface.get("tx_bytes", 0) for interface in networks.values()
        ),
    }
