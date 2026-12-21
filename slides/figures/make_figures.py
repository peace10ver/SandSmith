"""Charts for slides/deck.md. Numbers are copied from docs/ (cited per chart).

Run: python3 slides/figures/make_figures.py  -> slides/figures/*.svg
"""
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Circle

OUT = Path(__file__).parent
BLUE, GRAY, LIGHT, INK, INK2 = "#257de0", "#a3a3a3", "#d4d4d4", "#191919", "#666666"
plt.rcParams.update({
    "svg.fonttype": "none",  # keep text as text: the deck's Times renders it
    "font.family": "serif", "font.serif": ["Times New Roman", "Liberation Serif"],
    "font.size": 12, "text.color": INK, "axes.labelcolor": INK2,
    "xtick.color": INK2, "ytick.color": INK2, "axes.edgecolor": LIGHT,
    "axes.spines.top": False, "axes.spines.right": False,
})


def save(fig, name):
    fig.savefig(OUT / f"{name}.svg", bbox_inches="tight", transparent=True)
    plt.close(fig)


def hbars(ax, labels, values, title, fmt="{:.1f}%", hl=None, xmax=100, note=None):
    """One horizontal bar per row; rows in `hl` blue, the rest gray, value at the bar end."""
    hl = hl or set()
    ys = range(len(labels))[::-1]
    for y, lab, v in zip(ys, labels, values):
        if v is None:
            ax.text(1, y, note or "n/a", va="center", color=INK2, fontsize=10, style="italic")
            continue
        ax.barh(y, v, height=0.62, color=BLUE if lab in hl else GRAY)
        ax.text(v + xmax * 0.02, y, fmt.format(v), va="center", fontsize=13,
                fontweight="bold" if lab in hl else "normal")
    ax.set_yticks(list(ys), labels)
    ax.set_xlim(0, xmax * 1.18)
    ax.set_xticks([])
    ax.spines["bottom"].set_visible(False)
    ax.tick_params(axis="y", length=0)
    ax.set_title(title, fontsize=12, loc="left", color=INK)


# 1. Allowed syscalls over a service's life. docs/testing.md, dev set (5 apps), whitelist sizes.
fig, ax = plt.subplots(figsize=(4.6, 3.0))  # labels sit inside the plot so it fills a half-width column
t = [0, 4, 4, 10]
ax.plot([0, 10], [426, 426], color=GRAY, lw=2)
ax.plot([0, 10], [100, 100], color=GRAY, lw=2, ls=(0, (4, 2)))
ax.plot(t, [145, 145, 55, 55], color=BLUE, lw=2.5)
ax.axvline(4, color=INK2, lw=0.8, ls=":")
ax.text(4.12, 300, "transition:\nfirst accept4()", fontsize=10, color=INK2, va="center")
ax.text(0.15, 440, "Docker RuntimeDefault: 426", fontsize=12)
ax.text(9.85, 112, "SPO / Kubescape: ~100", fontsize=12, ha="right")
ax.text(9.85, 22, "SandSmith serving: ~55", fontsize=12, ha="right", color=BLUE, fontweight="bold")
ax.text(0.15, 158, "startup: ~145", fontsize=11, color=BLUE)
ax.text(2, -70, "STARTUP\nlibs, config, bind, fork", ha="center", fontsize=10, color=INK2)
ax.text(7, -70, "SERVING\nalmost all uptime", ha="center", fontsize=10, color=INK2)
ax.set_xlim(0, 10)
ax.set_ylim(0, 480)
ax.set_xticks([])
ax.set_ylabel("allowed syscalls")
save(fig, "privilege")

# 2. Same-run comparison, 18 apps / 36 versions. docs/testing.md v0.8.3 and v0.8.4-v0.8.6.
methods = ["Docker default", "SPO", "Kubescape-raw", "Kubescape-OCI", "SandSmith v0.8.3", "SandSmith v0.8.6"]
hl = {"SandSmith v0.8.3", "SandSmith v0.8.6"}
fig, axes = plt.subplots(1, 3, figsize=(9.6, 2.6), sharey=True)
hbars(axes[0], methods, [20.00, 31.11, 38.89, 19.44, 97.78, 97.78],
      "External attack probes blocked ↑", hl=hl)
hbars(axes[1], methods, [31.58, 34.04, 52.63, 31.58, 93.33, None],
      "In-process attacks blocked ↑", hl=hl, note="not re-run on the common set")
hbars(axes[2], methods, [0.0, 11.90, 15.87, 15.87, 12.70, 4.76],
      "Held-out features broken ↓", fmt="{:.2f}%", hl=hl, xmax=20)
fig.subplots_adjust(wspace=0.08)
save(fig, "compare")

# 3. Redis's own Tcl test suite, 5.0.7 + 6.0.20 pooled (905 + 1051). docs/security-tests.md.
fig, ax = plt.subplots(figsize=(4.2, 1.9))
pooled = [0, (170 + 184) / 19.56, (180 + 195) / 19.56, (24 + 28) / 19.56]
hbars(ax, ["Docker default", "SPO", "Kubescape", "SandSmith"], pooled,
      "Official Redis tests broken (1,956 tests) ↓", hl={"SandSmith"}, xmax=20)
save(fig, "redis_suite")

# 4. 5-minute wrk load, v0.8.6 rules, rps(SandSmith) / rps(unconfined). docs/security-tests.md.
load = {"nginx": (81306, 68183), "lighttpd": (68603, 60040), "prometheus": (63625, 54912),
        "apache": (75701, 69952), "gunicorn": (1971, 1890), "caddy": (70818, 68313),
        "jetty": (113486, 110582), "etcd": (87023, 85579), "fastify": (60729, 60752),
        "haproxy": (2057, 2065), "envoy": (1537, 1545), "redis": (63898, 66911)}
names = sorted(load, key=lambda k: load[k][1] / load[k][0])
fig, ax = plt.subplots(figsize=(4.4, 3.6))
hbars(ax, names[::-1], [100 * load[k][1] / load[k][0] for k in names[::-1]],
      "Throughput vs unconfined, 5-min load (12/12 survive)", fmt="{:.0f}%",
      hl=set(names), xmax=105)
save(fig, "throughput")

# 5. TAM / SAM / SOM, schematic (not to scale). Mordor Intelligence 2025; SOM is our assumption.
fig, ax = plt.subplots(figsize=(4.6, 3.4))
for r, c, y in [(1.0, "#e3efff", 0), (0.62, "#a9cdf7", -0.38), (0.28, BLUE, -0.72)]:
    ax.add_patch(Circle((0, y), r, color=c, lw=0))
ax.text(0, 0.72, r"TAM  \$3.06B → \$9.42B", ha="center", fontsize=13, fontweight="bold")
ax.text(0, 0.56, "container security, 2025 → 2031", ha="center", fontsize=10, color=INK2)
ax.text(0, -0.02, r"SAM  \$0.49B → \$1.77B", ha="center", fontsize=13, fontweight="bold")
ax.text(0, -0.17, "Kubernetes runtime security", ha="center", fontsize=10, color=INK)
ax.text(0, -0.70, "SOM", ha="center", fontsize=13, fontweight="bold", color="white")
ax.text(0, -0.84, r"~\$18M", ha="center", fontsize=13, color="white")
ax.set_xlim(-1.05, 1.05)
ax.set_ylim(-1.05, 1.05)
ax.set_aspect("equal")
ax.axis("off")
save(fig, "market")
