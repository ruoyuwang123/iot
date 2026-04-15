"""
PQC IoT Security Gateway — Evaluation Visualisation
=====================================================
Reads benchmark data from `results/benchmark_data.json` and generates
publication-quality charts for the evaluation report.

Charts produced (saved to results/):
  1. kem_latency.png         — ML-KEM-512 operation latency bar chart
  2. aes_latency.png         — AES-256-GCM encrypt/decrypt latency by payload size
  3. bandwidth_overhead.png  — Bandwidth overhead: plaintext vs encrypted
  4. latency_boxplot.png     — Distribution of KEM operation latencies

Usage:  python3 plot_results.py
"""

import json
import os
import numpy as np
import matplotlib
matplotlib.use("Agg")  # Non-interactive backend
import matplotlib.pyplot as plt

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
RESULTS_DIR = "results"
DATA_FILE = os.path.join(RESULTS_DIR, "benchmark_data.json")
DPI = 400

# Academic colour palette (muted, professional)
C = {
    "keygen":    "#3676B0",  # Steel Blue
    "encap":     "#4DAF4A",  # Muted Green
    "decap":     "#FF7F00",  # Warm Orange
    "encrypt":   "#7B4F9D",  # Muted Purple
    "decrypt":   "#E3422D",  # Muted Red
    "plaintext": "#90A4AE",  # Blue Grey
    "overhead":  "#FBC02D",  # Amber
    "handshake": "#1565C0",  # Dark Blue
}


def load_data():
    with open(DATA_FILE, "r") as f:
        return json.load(f)


# -----------------------------------------------------------------------
# Chart 1: ML-KEM Latency Bar Chart
# -----------------------------------------------------------------------
def plot_kem_latency(data):
    kem = data["kem"]
    n = data["config"]["iterations"]

    ops   = ["KeyGen", "Encap", "Decap"]
    means = [kem["keygen_mean"], kem["encap_mean"], kem["decap_mean"]]
    stds  = [kem["keygen_std"],  kem["encap_std"],  kem["decap_std"]]
    cols  = [C["keygen"], C["encap"], C["decap"]]

    fig, ax = plt.subplots(figsize=(8, 5.5))
    bars = ax.bar(ops, means, yerr=stds, capsize=10, width=0.55,
                  color=cols, edgecolor="black", linewidth=0.8, alpha=0.88)

    # Value labels — place well above the error bars
    max_top = max(m + s for m, s in zip(means, stds))
    pad = max_top * 0.12
    for bar, m, s in zip(bars, means, stds):
        ax.text(bar.get_x() + bar.get_width() / 2,
                bar.get_height() + s + pad,
                f"{m:.3f} ms", ha="center", va="bottom",
                fontsize=12, fontweight="bold")

    ax.set_ylabel("Latency (ms)", fontsize=13)
    ax.set_title(f"ML-KEM-512 Operation Latency  ({n} iterations)",
                 fontsize=14, fontweight="bold", pad=15)
    ax.set_ylim(bottom=0, top=max_top * 1.55)
    ax.tick_params(axis="both", labelsize=12)
    ax.grid(axis="y", alpha=0.25, linestyle="--")
    ax.set_axisbelow(True)

    # Info box
    info = (f"PK: {kem['public_key_bytes']} B  |  "
            f"CT: {kem['ciphertext_bytes']} B  |  "
            f"SS: {kem['shared_secret_bytes']} B")
    ax.text(0.5, 0.96, info, transform=ax.transAxes, fontsize=10,
            ha="center", va="top",
            bbox=dict(boxstyle="round,pad=0.4", fc="lightyellow",
                      ec="#BDBDBD", alpha=0.9))

    fig.tight_layout()
    outpath = os.path.join(RESULTS_DIR, "kem_latency.png")
    fig.savefig(outpath, dpi=DPI, bbox_inches="tight")
    plt.close(fig)
    print(f"  Saved: {outpath}")


# -----------------------------------------------------------------------
# Chart 2: AES-GCM Latency Grouped Bar
# -----------------------------------------------------------------------
def plot_aes_latency(data):
    aes = data["aes"]
    n   = data["config"]["iterations"]

    labels    = [r["label"] for r in aes]
    enc_means = [r["encrypt_mean"] for r in aes]
    dec_means = [r["decrypt_mean"] for r in aes]
    enc_stds  = [r["encrypt_std"]  for r in aes]
    dec_stds  = [r["decrypt_std"]  for r in aes]

    x     = np.arange(len(labels))
    width = 0.32

    fig, ax = plt.subplots(figsize=(10, 5.5))
    b1 = ax.bar(x - width/2, enc_means, width, yerr=enc_stds, capsize=5,
                label="Encrypt", color=C["encrypt"], edgecolor="black",
                linewidth=0.6, alpha=0.88)
    b2 = ax.bar(x + width/2, dec_means, width, yerr=dec_stds, capsize=5,
                label="Decrypt", color=C["decrypt"], edgecolor="black",
                linewidth=0.6, alpha=0.88)

    # Compute proper y-limit with headroom for labels
    all_tops = [m + s for m, s in zip(enc_means, enc_stds)] + \
               [m + s for m, s in zip(dec_means, dec_stds)]
    y_max = max(all_tops) if all_tops else 0.01
    ax.set_ylim(bottom=0, top=y_max * 1.45)
    label_offset = y_max * 0.04

    # Value labels — placed above error bars
    for bars, stds in [(b1, enc_stds), (b2, dec_stds)]:
        for bar, std in zip(bars, stds):
            h = bar.get_height()
            ax.text(bar.get_x() + bar.get_width() / 2,
                    h + std + label_offset,
                    f"{h:.4f}", ha="center", va="bottom", fontsize=9)

    ax.set_ylabel("Latency (ms)", fontsize=13)
    ax.set_title(f"AES-256-GCM Encrypt / Decrypt Latency by Payload Size  ({n} iterations)",
                 fontsize=13, fontweight="bold", pad=15)
    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=11)
    ax.tick_params(axis="y", labelsize=11)
    ax.legend(fontsize=12, framealpha=0.9)
    ax.grid(axis="y", alpha=0.25, linestyle="--")
    ax.set_axisbelow(True)

    fig.tight_layout()
    outpath = os.path.join(RESULTS_DIR, "aes_latency.png")
    fig.savefig(outpath, dpi=DPI, bbox_inches="tight")
    plt.close(fig)
    print(f"  Saved: {outpath}")


# -----------------------------------------------------------------------
# Chart 3: Bandwidth Overhead (two-panel)
# -----------------------------------------------------------------------
def plot_bandwidth_overhead(data):
    aes = data["aes"]
    kem = data["kem"]

    labels = [r["label"] for r in aes]
    pt     = [r["plaintext_bytes"]   for r in aes]
    oh     = [r["overhead_bytes"]    for r in aes]

    x     = np.arange(len(labels))
    width = 0.52

    fig, (ax1, ax2) = plt.subplots(
        1, 2, figsize=(14, 6.5),
        gridspec_kw={"width_ratios": [3, 1], "wspace": 0.30})

    # --- Left panel ---
    ax1.bar(x, pt, width, label="Original Plaintext",
            color=C["plaintext"], edgecolor="black", linewidth=0.6)
    ax1.bar(x, oh, width, bottom=pt,
            label="Encryption Overhead\n(Nonce + GCM Tag + Base64 + JSON)",
            color=C["overhead"], edgecolor="black", linewidth=0.6)

    max_total = max(p + o for p, o in zip(pt, oh))
    for i, (p, o) in enumerate(zip(pt, oh)):
        total = p + o
        ratio = total / p
        ax1.text(i, total + max_total * 0.03,
                 f"{total} B\n({ratio:.2f}\u00d7)",
                 ha="center", va="bottom", fontsize=10, fontweight="bold")

    ax1.set_ylabel("Payload Size (bytes)", fontsize=12)
    ax1.set_title("Bandwidth Overhead:\nPlaintext vs Encrypted Payload",
                  fontsize=13, fontweight="bold", pad=12)
    ax1.set_xticks(x)
    ax1.set_xticklabels(labels, rotation=20, ha="right", fontsize=10)
    ax1.tick_params(axis="y", labelsize=11)
    ax1.legend(loc="upper left", fontsize=10, framealpha=0.9)
    ax1.set_ylim(top=max_total * 1.22)
    ax1.grid(axis="y", alpha=0.25, linestyle="--")
    ax1.set_axisbelow(True)

    # --- Right panel ---
    hs_data   = [kem["public_key_bytes"], kem["ciphertext_bytes"]]
    hs_labels = ["Public Key\n(PK)", "Ciphertext\n(CT)"]
    hs_colors = [C["handshake"], C["encap"]]

    bars3 = ax2.bar(hs_labels, hs_data, width=0.50,
                    color=hs_colors, edgecolor="black", linewidth=0.6)
    for bar, val in zip(bars3, hs_data):
        ax2.text(bar.get_x() + bar.get_width() / 2,
                 bar.get_height() + 15,
                 f"{val} B", ha="center", va="bottom",
                 fontweight="bold", fontsize=12)

    total_hs = sum(hs_data)
    ax2.set_title(f"PQC Handshake Cost\n(One-time: {total_hs} B)",
                  fontsize=13, fontweight="bold", pad=12)
    ax2.set_ylabel("Size (bytes)", fontsize=12)
    ax2.tick_params(axis="both", labelsize=11)
    ax2.set_ylim(top=max(hs_data) * 1.18)
    ax2.grid(axis="y", alpha=0.25, linestyle="--")
    ax2.set_axisbelow(True)

    outpath = os.path.join(RESULTS_DIR, "bandwidth_overhead.png")
    fig.savefig(outpath, dpi=DPI, bbox_inches="tight")
    plt.close(fig)
    print(f"  Saved: {outpath}")


# -----------------------------------------------------------------------
# Chart 4: KEM Latency Box Plot
# -----------------------------------------------------------------------
def plot_latency_boxplot(data):
    kem = data["kem"]
    n   = data["config"]["iterations"]

    fig, ax = plt.subplots(figsize=(8, 5.5))

    box_data = [kem["keygen_ms"], kem["encap_ms"], kem["decap_ms"]]
    tick_labels = ["KeyGen", "Encap", "Decap"]
    colors = [C["keygen"], C["encap"], C["decap"]]

    bp = ax.boxplot(box_data, tick_labels=tick_labels, patch_artist=True,
                    showmeans=True, meanline=True,
                    meanprops=dict(linestyle="--", linewidth=1.5, color="black"),
                    medianprops=dict(linewidth=1.5, color="black"),
                    whiskerprops=dict(linewidth=1.2),
                    capprops=dict(linewidth=1.2),
                    flierprops=dict(marker="o", markersize=5, alpha=0.6))

    for patch, col in zip(bp["boxes"], colors):
        patch.set_facecolor(col)
        patch.set_alpha(0.75)

    ax.set_ylabel("Latency (ms)", fontsize=13)
    ax.set_title(f"ML-KEM-512 Latency Distribution  ({n} iterations)",
                 fontsize=14, fontweight="bold", pad=15)
    ax.tick_params(axis="both", labelsize=12)
    ax.grid(axis="y", alpha=0.25, linestyle="--")
    ax.set_axisbelow(True)

    ax.plot([], [], linestyle="--", color="black", label="Mean")
    ax.plot([], [], linestyle="-",  color="black", linewidth=1.5, label="Median")
    ax.legend(loc="upper right", fontsize=11, framealpha=0.9)

    fig.tight_layout()
    outpath = os.path.join(RESULTS_DIR, "latency_boxplot.png")
    fig.savefig(outpath, dpi=DPI, bbox_inches="tight")
    plt.close(fig)
    print(f"  Saved: {outpath}")


# -----------------------------------------------------------------------
# Main
# -----------------------------------------------------------------------
def main():
    if not os.path.exists(DATA_FILE):
        print(f"Error: {DATA_FILE} not found. Run run_benchmark.py first.")
        return

    print("=" * 60)
    print("  PQC IoT Gateway — Generating Evaluation Charts")
    print("=" * 60)

    data = load_data()
    print(f"  Data: {data['config']['iterations']} iterations, "
          f"{data['config']['timestamp']}")
    print()

    plot_kem_latency(data)
    plot_aes_latency(data)
    plot_bandwidth_overhead(data)
    plot_latency_boxplot(data)

    print(f"\n{'='*60}")
    print(f"  All charts saved to {RESULTS_DIR}/")
    print(f"{'='*60}")


if __name__ == "__main__":
    main()
