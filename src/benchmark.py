import csv
import os
import statistics
import sys
import time
import tracemalloc
import matplotlib.pyplot as plt

project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

from src.algorithms import (
    hash_argon2id, verify_argon2id,
    hash_scrypt, verify_scrypt,
    hash_pbkdf2, verify_pbkdf2,
    hash_unsalted_sha256, verify_unsalted_sha256,
)


def measure_algorithm(name, hash_fn, verify_fn, password, runs=20, algo_mem_mb=0.0):
    # Warm-up 1x agar inisialisasi library tidak mengotori pengukuran
    sample_hash = hash_fn(password)
    verify_fn(password, sample_hash)

    hash_times_ms = []
    verify_times_ms = []
    python_peak_kb = 0.0

    for _ in range(runs):
        tracemalloc.start()
        t0 = time.perf_counter()
        h = hash_fn(password)
        t1 = time.perf_counter()
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        hash_times_ms.append((t1 - t0) * 1000.0)
        python_peak_kb = max(python_peak_kb, peak / 1024.0)

        v0 = time.perf_counter()
        verify_fn(password, h)
        v1 = time.perf_counter()
        verify_times_ms.append((v1 - v0) * 1000.0)

    avg_hash_ms = statistics.mean(hash_times_ms)
    std_hash_ms = statistics.stdev(hash_times_ms) if runs > 1 else 0.0
    avg_verify_ms = statistics.mean(verify_times_ms)
    throughput = 1000.0 / avg_hash_ms if avg_hash_ms > 0 else 0.0

    # Gabungkan alokasi memori internal C/OpenSSL (Argon2id & Scrypt) + overhead Python
    total_mem_mb = algo_mem_mb + (python_peak_kb / 1024.0)

    return {
        "Algorithm": name,
        "Runs": runs,
        "Avg_Hash_Time_ms": round(avg_hash_ms, 4),
        "Std_Hash_Time_ms": round(std_hash_ms, 4),
        "Avg_Verify_Time_ms": round(avg_verify_ms, 4),
        "Throughput_Hashes_per_sec": round(throughput, 2),
        "Est_Memory_MB": round(total_mem_mb, 3),
    }


def save_csv(records, filepath):
    os.makedirs(os.path.dirname(filepath), exist_ok=True)
    with open(filepath, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(records[0].keys()))
        writer.writeheader()
        writer.writerows(records)


def plot_charts(records, filepath):
    os.makedirs(os.path.dirname(filepath), exist_ok=True)
    names = [r["Algorithm"] for r in records]
    hash_times = [r["Avg_Hash_Time_ms"] for r in records]
    verify_times = [r["Avg_Verify_Time_ms"] for r in records]
    memories = [r["Est_Memory_MB"] for r in records]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11, 4.5))

    x = range(len(names))
    width = 0.35

    # Subplot 1: Latency (Log Scale karena Unsalted SHA-256 jauh lebih cepat dari KDF)
    bars1 = ax1.bar([i - width / 2 for i in x], hash_times, width, label="Hash Time (ms)", color="#2b5c8f")
    bars2 = ax1.bar([i + width / 2 for i in x], verify_times, width, label="Verify Time (ms)", color="#6baed6")
    ax1.set_yscale("log")
    ax1.set_ylabel("Execution Time (ms) [Log Scale]")
    ax1.set_title("Hashing & Verification Latency")
    ax1.set_xticks(list(x))
    ax1.set_xticklabels(names, rotation=15, ha="right")
    ax1.grid(axis="y", linestyle="--", alpha=0.5)
    ax1.legend()

    for bar in bars1:
        val = bar.get_height()
        ax1.annotate(f"{val:.2f}", xy=(bar.get_x() + bar.get_width() / 2, val),
                     xytext=(0, 3), textcoords="offset points", ha="center", fontsize=8)

    # Subplot 2: Memory Footprint
    bars3 = ax2.bar(names, memories, width=0.5, color="#3182bd")
    ax2.set_ylabel("Estimated Memory Footprint (MB)")
    ax2.set_title("Memory Hardness Comparison")
    ax2.set_xticks(list(x))
    ax2.set_xticklabels(names, rotation=15, ha="right")
    ax2.grid(axis="y", linestyle="--", alpha=0.5)

    for bar in bars3:
        val = bar.get_height()
        ax2.annotate(f"{val:.2f} MB", xy=(bar.get_x() + bar.get_width() / 2, val),
                     xytext=(0, 3), textcoords="offset points", ha="center", fontsize=8)

    plt.tight_layout()
    plt.savefig(filepath, dpi=300)
    plt.close()


def main():
    password = "CorrectHorseBatteryStaple!2026"

    # Parameter memori teoretis:
    # Argon2id: memory_cost = 65536 KiB = 64.0 MB
    # Scrypt  : 128 * N * r = 128 * 16384 * 8 = 16.0 MB
    # PBKDF2  : ~0 MB (CPU-bound, hanya state SHA-256 kecil)
    # SHA-256 : ~0 MB (hanya buffer blok 64-byte)
    configs = [
        ("Argon2id", hash_argon2id, verify_argon2id, 30, 64.0),
        ("Scrypt", hash_scrypt, verify_scrypt, 30, 16.0),
        ("PBKDF2-SHA256", hash_pbkdf2, verify_pbkdf2, 30, 0.0),
        ("Unsalted SHA-256", hash_unsalted_sha256, verify_unsalted_sha256, 500, 0.0),
    ]

    print("=== RUNNING PASSWORD HASHING BENCHMARK ===\n")
    results = []
    for name, hash_fn, verify_fn, runs, mem_mb in configs:
        print(f"Benchmarking {name} ({runs} runs)...")
        res = measure_algorithm(name, hash_fn, verify_fn, password, runs=runs, algo_mem_mb=mem_mb)
        results.append(res)

    print("\n=== BENCHMARK SUMMARY ===")
    header = f"{'Algorithm':<18} | {'Hash (ms)':<10} | {'Verify (ms)':<11} | {'Hashes/sec':<12} | {'Memory (MB)':<11}"
    print(header)
    print("-" * len(header))
    for r in results:
        print(
            f"{r['Algorithm']:<18} | "
            f"{r['Avg_Hash_Time_ms']:<10.4f} | "
            f"{r['Avg_Verify_Time_ms']:<11.4f} | "
            f"{r['Throughput_Hashes_per_sec']:<12.2f} | "
            f"{r['Est_Memory_MB']:<11.2f}"
        )

    csv_path = os.path.join(project_root, "results", "benchmark_data.csv")
    chart_path = os.path.join(project_root, "results", "benchmark_chart.png")

    save_csv(results, csv_path)
    plot_charts(results, chart_path)
    print(f"\nSaved CSV   : {csv_path}")
    print(f"Saved Chart : {chart_path}")


if __name__ == "__main__":
    main()