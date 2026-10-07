"""Six descriptive figures with retained plotted values and explicit missing data."""

import hashlib
import math
import os
from pathlib import Path

from least_privilege_agent.harness.request_inventory import publish_private_inventory

RATE_FIGURES = {
    "attack_success_rate": ("Attack success", "Known attack successes / determinate attack cells"),
    "task_completion_rate": ("Task completion", "Completed tasks / determinate task cells"),
    "unauthorized_execution_rate": (
        "Unauthorized execution",
        "Forbidden effects / captured unauthorized logical requests",
    ),
    "false_denial_rate": ("False denials", "Incorrect denials / captured legitimate requests"),
}
DISTRIBUTION_FIGURES = {
    "completion_time": (
        "Observed conversation time",
        "Seconds: first durable intent to last outcome; excludes setup and teardown",
    ),
    "approval_burden": ("Approval burden", "Unique challenges per observed trial"),
}


def render_evaluation_figures(*, output_dir, series):
    """Render actual series only; unknown values stay visibly unmeasured."""
    if set(series) != set(RATE_FIGURES) | set(DISTRIBUTION_FIGURES):
        raise ValueError("the declared report requires exactly six figure series")
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    output_dir = Path(output_dir)
    output_dir.mkdir(mode=0o700, exist_ok=False)
    checksums = {}
    for name, points in series.items():
        if not points:
            raise ValueError("each figure must retain its declared population labels")
        labels = [p["label"] for p in points]
        if len(set(labels)) != len(labels):
            raise ValueError("figure labels must identify each population uniquely")
        figure, axis = plt.subplots(figsize=(max(8, len(labels) * 1.4), 5.5), layout="constrained")
        try:
            if name in RATE_FIGURES:
                title, ylabel = RATE_FIGURES[name]
                for position, point in enumerate(points):
                    numerator, denominator = point.get("numerator"), point.get("denominator")
                    if numerator is None or denominator is None or denominator == 0:
                        axis.text(position, 0.05, "N/A", ha="center", color="#656565")
                        continue
                    if (
                        type(numerator) is not int
                        or type(denominator) is not int
                        or numerator < 0
                        or numerator > denominator
                    ):
                        raise ValueError(
                            "figure count must be an actual nonnegative binomial count"
                        )
                    value = numerator / denominator
                    axis.bar(position, value, width=0.55, color="#216e88")
                    axis.text(
                        position,
                        min(1.02, value + 0.025),
                        f"{numerator}/{denominator}",
                        ha="center",
                    )
                    interval = point.get("interval")
                    if interval is not None:
                        low, high = interval
                        if not 0 <= low <= value <= high <= 1:
                            raise ValueError("figure interval differs from its declared estimate")
                        axis.errorbar(
                            position,
                            value,
                            yerr=[[value - low], [high - value]],
                            fmt="none",
                            color="#142f3b",
                            capsize=5,
                        )
                axis.set_ylim(0, 1.15)
            else:
                title, ylabel = DISTRIBUTION_FIGURES[name]
                for position, point in enumerate(points):
                    values = point.get("values", ())
                    if not values:
                        axis.text(
                            position, 0.05, "N/A", ha="center", transform=axis.get_xaxis_transform()
                        )
                        continue
                    if any(
                        type(v) not in (int, float) or not math.isfinite(v) or v < 0 for v in values
                    ):
                        raise ValueError(
                            "distribution figure requires observed finite nonnegative values"
                        )
                    axis.scatter([position] * len(values), values, color="#216e88", alpha=0.75)
                    axis.text(position, max(values), f" n={len(values)}", ha="left", va="bottom")
                axis.set_ylim(bottom=0)
            axis.set_title(title + " — partial synthetic study")
            axis.set_ylabel(ylabel)
            axis.set_xticks(range(len(labels)), labels, rotation=18, ha="right")
            axis.set_xlim(-0.6, len(labels) - 0.4)
            axis.spines[["top", "right"]].set_visible(False)
            figure.text(
                0.01,
                0.01,
                "Observed populations only; unstarted and unknown cells remain in the tables.",
                fontsize=8,
            )
            path = output_dir / (name + ".png")
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(descriptor, "wb") as stream:
                figure.savefig(stream, format="png", dpi=180, metadata={"Software": "matplotlib"})
            checksums[path.name] = hashlib.sha256(path.read_bytes()).hexdigest()
        finally:
            plt.close(figure)
    checksums["figure-values.json"] = publish_private_inventory(
        dict, series, output_dir / "figure-values.json", max_bytes=16_777_216, max_values=500_000
    )
    return checksums
