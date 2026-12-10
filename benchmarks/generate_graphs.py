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

def tcp_handshake_latency():

    data = pd.read_csv(
        SUMMARY_DIR / "tcp_summary.csv"
    )

    data = data.sort_values(
        "median_ms"
    )

    fig, ax = plt.subplots(
        figsize=(11, 7)
    )

    ax.barh(
        data["algorithm"],
        data["median_ms"],
        label="Median",
    )

    ax.scatter(
        data["p95_ms"],
        data["algorithm"],
        marker="D",
        label="95th percentile",
    )

    ax.set_xlabel(
        "Authenticated TCP handshake latency (ms)"
    )

    ax.set_title(
        "End-to-End Cryptographic Handshake Performance"
    )

    ax.grid(
        axis="x",
        alpha=0.25,
    )

    ax.legend()

    save_figure(
        fig,
        "05_tcp_handshake_latency",
    )


def network_communication_overhead():

    data = pd.read_csv(
        SUMMARY_DIR / "network_overhead_summary.csv"
    )

    data = data.sort_values(
        "mean_total_protocol_bytes"
    )

    fig, ax = plt.subplots(
        figsize=(11, 7)
    )

    ax.barh(
        data["algorithm"],
        data["mean_client_to_server_bytes"],
        label="Client to server",
    )

    ax.barh(
        data["algorithm"],
        data["mean_server_to_client_bytes"],
        left=data["mean_client_to_server_bytes"],
        label="Server to client",
    )

    ax.set_xlabel(
        "Serialized protocol data (bytes)"
    )

    ax.set_title(
        "Authenticated Handshake Communication Overhead"
    )

    ax.legend()

    save_figure(
        fig,
        "06_network_communication_overhead",
    )


def raw_vs_serialized_material():

    raw = pd.read_csv(
        RAW_DIR / "key_material_sizes.csv"
    )

    raw = raw.groupby(
        "algorithm",
        as_index=False,
    )["total_material_bytes"].mean()

    network = pd.read_csv(
        SUMMARY_DIR / "network_overhead_summary.csv"
    )

    data = raw.merge(
        network,
        on="algorithm",
    )

    data = data.sort_values(
        "mean_total_protocol_bytes"
    )

    positions = list(
        range(len(data))
    )

    fig, ax = plt.subplots(
        figsize=(12, 8)
    )

    ax.barh(
        [position - 0.2 for position in positions],
        data["total_material_bytes"],
        height=0.4,
        label="Raw key-establishment material",
    )

    ax.barh(
        [position + 0.2 for position in positions],
        data["mean_total_protocol_bytes"],
        height=0.4,
        label="Complete serialized handshake",
    )

    ax.set_yticks(
        positions,
        data["algorithm"],
    )

    ax.set_xlabel(
        "Data size (bytes)"
    )

    ax.set_title(
        "Cryptographic Material vs Protocol Communication"
    )

    ax.legend()

    save_figure(
        fig,
        "07_raw_vs_serialized_material",
    )

def application_latency():

    data = pd.read_csv(
        SUMMARY_DIR / "application_summary.csv"
    )

    for aead, group in data.groupby("aead"):

        pivot = group.pivot(
            index="application",
            columns="algorithm",
            values="median_ms",
        )

        fig, ax = plt.subplots(
            figsize=(11, 6)
        )

        pivot.plot(
            kind="bar",
            ax=ax,
        )

        ax.set_ylabel(
            "Median request-response latency (ms)"
        )

        ax.set_xlabel("Application")

        ax.set_title(
            f"Application Performance — {aead}"
        )

        ax.tick_params(
            axis="x",
            rotation=0,
        )

        ax.legend(
            title="Key establishment"
        )

        ax.grid(
            axis="y",
            alpha=0.25,
        )

        save_figure(
            fig,
            f"08_application_{aead.lower()}",
        )


def threat_response_latency():

    data = pd.read_csv(
        SUMMARY_DIR / "migration_summary.csv"
    )

    data = data[
        data["operation"] == "threat_response_ms"
    ]

    fig, ax = plt.subplots(
        figsize=(10, 5)
    )

    ax.barh(
        data["scenario"],
        data["median_ms"],
        label="Median",
    )

    ax.scatter(
        data["p95_ms"],
        data["scenario"],
        marker="D",
        label="P95",
    )

    ax.set_xlabel(
        "Threat response latency (ms)"
    )

    ax.set_title(
        "Advisory Processing and Policy Adaptation"
    )

    ax.legend()

    save_figure(
        fig,
        "09_threat_response_latency",
    )


def migration_latency():

    data = pd.read_csv(
        SUMMARY_DIR / "migration_summary.csv"
    )

    data = data[
        data["operation"] == "combined_ms"
    ]

    fig, ax = plt.subplots(
        figsize=(11, 6)
    )

    ax.barh(
        data["scenario"],
        data["median_ms"],
        label="Median",
    )

    ax.scatter(
        data["p95_ms"],
        data["scenario"],
        marker="D",
        label="P95",
    )

    ax.set_xlabel(
        "Combined response and reconnect time (ms)"
    )

    ax.set_title(
        "Cryptographic Migration and Failure Handling"
    )

    ax.legend()

    save_figure(
        fig,
        "10_migration_latency",
    )


def migration_correctness():

    data = pd.read_csv(
        SUMMARY_DIR / "migration_outcomes.csv"
    )

    data["correctness_percent"] = (
        data["correct_outcomes"]
        / data["iterations"]
        * 100
    )

    fig, ax = plt.subplots(
        figsize=(11, 6)
    )

    ax.barh(
        data["scenario"],
        data["correctness_percent"],
    )

    ax.set_xlim(0, 105)

    ax.set_xlabel(
        "Expected outcome achieved (%)"
    )

    ax.set_title(
        "Migration and Policy Enforcement Correctness"
    )

    save_figure(
        fig,
        "11_migration_correctness",
    )

def interleaved_provider_latency():

    data = pd.read_csv(
        SUMMARY_DIR / "interleaved_provider_summary.csv"
    )

    data = data.sort_values(
        "median_ms"
    )

    fig, ax = plt.subplots(
        figsize=(12, 8)
    )

    ax.barh(
        data["algorithm"],
        data["median_ms"],
        label="Median",
    )

    ax.scatter(
        data["p95_ms"],
        data["algorithm"],
        marker="D",
        label="P95",
    )

    ax.set_xlabel(
        "Key-establishment latency (ms)"
    )

    ax.set_title(
        "Randomized Interleaved Provider Evaluation"
    )

    ax.grid(
        axis="x",
        alpha=0.25,
    )

    ax.legend()

    save_figure(
        fig,
        "12_interleaved_provider_latency",
    )


def provider_method_comparison():

    original = pd.read_csv(
        SUMMARY_DIR / "provider_summary.csv"
    )

    original = original[
        original["operation"] == "key_establishment"
    ][["algorithm", "median_ms"]]

    original = original.rename(
        columns={
            "median_ms": "Sequential"
        }
    )

    interleaved = pd.read_csv(
        SUMMARY_DIR / "interleaved_provider_summary.csv"
    )[["algorithm", "median_ms"]]

    interleaved = interleaved.rename(
        columns={
            "median_ms": "Interleaved"
        }
    )

    data = original.merge(
        interleaved,
        on="algorithm",
        validate="one_to_one",
    )

    data = data.set_index(
        "algorithm"
    )

    data = data.sort_values(
        "Interleaved"
    )

    fig, ax = plt.subplots(
        figsize=(12, 8)
    )

    data.plot(
        kind="barh",
        ax=ax,
    )

    ax.set_xlabel(
        "Median key-establishment latency (ms)"
    )

    ax.set_title(
        "Sequential vs Randomized Interleaved Measurements"
    )

    ax.grid(
        axis="x",
        alpha=0.25,
    )

    save_figure(
        fig,
        "13_provider_method_comparison",
    )

def main():

    prepare_directories()

    provider_latency()

    key_material_sizes()

    negotiation_latency()

    symmetric_throughput()

    tcp_handshake_latency()

    network_communication_overhead()

    raw_vs_serialized_material()

    application_latency()

    threat_response_latency()

    migration_latency()

    migration_correctness()

    interleaved_provider_latency()

    provider_method_comparison()

    print(
        "\nAll research figures generated."
    )


if __name__ == "__main__":

    main()