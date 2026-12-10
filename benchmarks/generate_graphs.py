"""Generate research figures from benchmark CSV files."""

import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt

import pandas as pd

from benchmarks.common import (
    RAW_DIR,
    SUMMARY_DIR,
    FIGURES_DIR,
    prepare_directories,
)


plt.rcParams.update(
    {
        "font.family": "serif",
        "font.size": 11,
        "figure.dpi": 150,
        "savefig.dpi": 300,
    }
)


def save_figure(fig, name):

    fig.tight_layout()

    fig.savefig(
        FIGURES_DIR / f"{name}.png",
        bbox_inches="tight",
    )

    fig.savefig(
        FIGURES_DIR / f"{name}.pdf",
        bbox_inches="tight",
    )

    plt.close(fig)

    print(
        f"Generated: {name}"
    )


def provider_latency():

    data = pd.read_csv(
        SUMMARY_DIR / "provider_summary.csv"
    )

    data = data[
        data["operation"] == "key_establishment"
    ].sort_values("median_ms")

    fig, ax = plt.subplots(
        figsize=(11, 7)
    )

    ax.barh(
        data["algorithm"],
        data["median_ms"],
    )

    ax.set_xlabel(
        "Median key-establishment latency (ms)"
    )

    ax.set_title(
        "Cryptographic Key-Establishment Performance"
    )

    ax.grid(
        axis="x",
        alpha=0.25,
    )

    save_figure(
        fig,
        "01_provider_latency",
    )


def key_material_sizes():

    data = pd.read_csv(
        RAW_DIR / "key_material_sizes.csv"
    )

    grouped = data.groupby(
        "algorithm"
    )[
        [
            "client_share_bytes",
            "server_response_bytes",
        ]
    ].mean()

    grouped["total"] = (
        grouped["client_share_bytes"]
        + grouped["server_response_bytes"]
    )

    grouped = grouped.sort_values(
        "total"
    )

    fig, ax = plt.subplots(
        figsize=(11, 7)
    )

    ax.barh(
        grouped.index,
        grouped["client_share_bytes"],
        label="Client share",
    )

    ax.barh(
        grouped.index,
        grouped["server_response_bytes"],
        left=grouped["client_share_bytes"],
        label="Server response",
    )

    ax.set_xlabel(
        "Raw cryptographic material (bytes)"
    )

    ax.set_title(
        "Key-Establishment Material Overhead"
    )

    ax.legend()

    save_figure(
        fig,
        "02_key_material_sizes",
    )


def negotiation_latency():

    data = pd.read_csv(
        SUMMARY_DIR / "negotiation_summary.csv"
    )

    fig, ax = plt.subplots(
        figsize=(10, 5)
    )

    ax.barh(
        data["scenario"],
        data["median_ms"],
    )

    ax.set_xlabel(
        "Median negotiation latency (ms)"
    )

    ax.set_title(
        "Dynamic Negotiation Performance"
    )

    ax.grid(
        axis="x",
        alpha=0.25,
    )

    save_figure(
        fig,
        "03_negotiation_latency",
    )


def symmetric_throughput():

    data = pd.read_csv(
        SUMMARY_DIR / "symmetric_summary.csv"
    )

    for operation in (
        "encryption",
        "decryption",
    ):

        subset = data[
            data["operation"] == operation
        ]

        fig, ax = plt.subplots(
            figsize=(9, 5)
        )

        for algorithm, group in subset.groupby(
            "algorithm"
        ):

            group = group.sort_values(
                "payload_bytes"
            )

            ax.plot(
                group["payload_bytes"],
                group["throughput_mib_per_second"],
                marker="o",
                label=algorithm,
            )

        ax.set_xscale("log", base=2)

        ax.set_xlabel(
            "Payload size (bytes)"
        )

        ax.set_ylabel(
            "Throughput (MiB/s)"
        )

        ax.set_title(
            f"AEAD {operation.title()} Performance"
        )

        ax.grid(alpha=0.25)

        ax.legend()

        save_figure(
            fig,
            f"04_aead_{operation}",
        )


def main():

    prepare_directories()

    provider_latency()

    key_material_sizes()

    negotiation_latency()

    symmetric_throughput()

    print(
        "\nAll preliminary figures generated."
    )


if __name__ == "__main__":

    main()