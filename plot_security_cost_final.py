import csv
from pathlib import Path

import numpy as np

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt


# --------------------------------------------------
# Input and output
# --------------------------------------------------

INPUT = Path(
    "results/phase12_mutual_auth/trials.csv"
)

OUTPUT = Path(
    "security_cost_500_devices_8_workers_pqc_bold"
)

POLICIES = [
    "session_renewal",
    "periodic_matched",
    "risk_adaptive",
    "always_full",
]

LABELS = {
    "session_renewal": "Renewal only",
    "periodic_matched": "Periodic-matched",
    "risk_adaptive": "Risk-adaptive",
    "always_full": "Always-full",
}

COLORS = {
    "session_renewal": "#C45F3D",
    "periodic_matched": "#7855A1",
    "risk_adaptive": "#006D9F",
    "always_full": "#1B805C",
}


# --------------------------------------------------
# Read actual trial results
# --------------------------------------------------

with INPUT.open(newline="") as f:
    rows = list(csv.DictReader(f))

data = {}

for policy in POLICIES:

    selected = [
        r for r in rows
        if r["devices"] == "500"
        and r["workers"] == "8"
        and r["suite"] == "pqc"
        and r["policy"] == policy
    ]

    if len(selected) != 100:
        raise ValueError(
            f"{policy}: expected 100 trials, "
            f"found {len(selected)}"
        )

    latency = np.array([
        float(r["mean_latency_ms"])
        for r in selected
    ])

    exposure = np.array([
        100.0 * float(
            r["compromised_renewal_accept_rate"]
        )
        for r in selected
    ])

    data[policy] = {
        "latency": latency,
        "exposure": exposure,
    }


# --------------------------------------------------
# Bootstrap confidence intervals
# --------------------------------------------------

def bootstrap_ci(values, seed, iterations=5000):

    rng = np.random.default_rng(seed)

    values = np.asarray(values, dtype=float)

    indices = rng.integers(
        0,
        len(values),
        size=(iterations, len(values)),
    )

    means = values[indices].mean(axis=1)

    return np.percentile(
        means,
        [2.5, 97.5],
    )


# --------------------------------------------------
# Figure formatting
# --------------------------------------------------

plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "font.size": 11,
    "font.weight": "bold",
    "axes.labelsize": 12,
    "axes.labelweight": "bold",
    "axes.linewidth": 1.25,
    "xtick.labelsize": 10,
    "ytick.labelsize": 10,
    "legend.fontsize": 10,
    "pdf.fonttype": 42,
    "ps.fonttype": 42,
    "savefig.facecolor": "white",
})

fig, ax = plt.subplots(figsize=(8.4, 5.5))

fig.subplots_adjust(
    left=0.13,
    right=0.97,
    bottom=0.16,
    top=0.80,
)


# --------------------------------------------------
# Plot measured results
# --------------------------------------------------

for index, policy in enumerate(POLICIES):

    values = data[policy]

    x = values["latency"].mean()
    y = values["exposure"].mean()

    x_low, x_high = bootstrap_ci(
        values["latency"],
        seed=2026 + index,
    )

    y_low, y_high = bootstrap_ci(
        values["exposure"],
        seed=3026 + index,
    )

    ax.errorbar(
        x,
        y,
        xerr=[[
            max(0, x - x_low)
        ], [
            max(0, x_high - x)
        ]],
        yerr=[[
            max(0, y - y_low)
        ], [
            max(0, y_high - y)
        ]],
        fmt="o",
        markersize=11,
        markeredgecolor="white",
        markeredgewidth=1.5,
        color=COLORS[policy],
        ecolor=COLORS[policy],
        elinewidth=2,
        capsize=5,
        label=LABELS[policy],
        zorder=5,
    )

    print(
        LABELS[policy],
        f"latency={x:.3f}",
        f"latency_CI=[{x_low:.3f},{x_high:.3f}]",
        f"exposure={y:.3f}",
        f"exposure_CI=[{y_low:.3f},{y_high:.3f}]",
    )


# --------------------------------------------------
# Numeric labels
# --------------------------------------------------

offsets = {
    "session_renewal": (13, -16),
    "periodic_matched": (13, 12),
    "risk_adaptive": (17, 12),
    "always_full": (-13, 13),
}

for policy in POLICIES:

    x = data[policy]["latency"].mean()
    y = data[policy]["exposure"].mean()

    dx, dy = offsets[policy]

    ax.annotate(
        f"{x:.2f} ms, {y:.2f}%",
        (x, y),
        xytext=(dx, dy),
        textcoords="offset points",
        ha="right" if dx < 0 else "left",
        va="center",
        fontsize=9.5,
        fontweight="bold",
        color=COLORS[policy],
    )


# --------------------------------------------------
# Axes and legend
# --------------------------------------------------

ax.set_xlim(20, 175)
ax.set_ylim(-8, 110)

ax.set_xlabel(
    "Mean request latency (ms)",
    fontweight="bold",
    labelpad=10,
)

ax.set_ylabel(
    "Modeled compromised-renewal exposure (%)",
    fontweight="bold",
    labelpad=10,
)

ax.grid(
    alpha=0.17,
    linewidth=0.8,
)

ax.set_axisbelow(True)

ax.spines["top"].set_visible(False)
ax.spines["right"].set_visible(False)

for tick in (
    ax.get_xticklabels()
    + ax.get_yticklabels()
):
    tick.set_fontweight("bold")

legend = ax.legend(
    loc="lower center",
    bbox_to_anchor=(0.5, 1.02),
    ncol=2,
    frameon=False,
)

for label in legend.get_texts():
    label.set_fontweight("bold")


# --------------------------------------------------
# Save publication figures
# --------------------------------------------------

fig.savefig(
    OUTPUT.with_suffix(".pdf"),
    bbox_inches="tight",
)

fig.savefig(
    OUTPUT.with_suffix(".png"),
    dpi=600,
    bbox_inches="tight",
)

plt.close(fig)

print("\nSaved:")
print(OUTPUT.with_suffix(".pdf"))
print(OUTPUT.with_suffix(".png"))