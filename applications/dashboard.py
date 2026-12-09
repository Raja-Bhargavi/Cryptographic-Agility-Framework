"""Interactive dashboard for cryptographic agility."""

import json
import sys

from pathlib import Path
from unittest.mock import patch
from contextlib import nullcontext

import streamlit as st


PROJECT_ROOT = Path(
    __file__
).resolve().parents[1]

if str(PROJECT_ROOT) not in sys.path:

    sys.path.insert(
        0,
        str(PROJECT_ROOT),
    )


from applications.business import (
    HANDLERS,
    sample_payload,
)

from applications.harness import (
    endpoints,
    exchange,
)

from core.advisory_loader import get_advisory

from core.provider_health import (
    provider_health_report,
)

from core.provider_errors import (
    ProviderUnavailableError,
)


st.set_page_config(
    page_title="Cryptographic Agility Framework",
    layout="wide",
)


def reset_endpoints(legacy):

    client, server = endpoints(
        legacy=legacy
    )

    st.session_state.client = client

    st.session_state.server = server

    st.session_state.legacy = legacy

    st.session_state.history = []

    st.session_state.last_assessment = None


def provider_context(failure):

    if failure:

        return patch(
            "providers.pqc.load_oqs",
            side_effect=ProviderUnavailableError(
                "liboqs",
                "Simulated dashboard dependency failure",
            ),
        )

    return nullcontext()


st.title(
    "Cryptographic Agility Framework"
)

st.caption(
    "Post-quantum migration, runtime provider resilience "
    "and application-independent secure communication."
)

st.warning(
    "Research prototype. All security advisories and "
    "dependency failures shown here are controlled simulations."
)


st.sidebar.header(
    "Environment configuration"
)

legacy = st.sidebar.checkbox(
    "Legacy server (X25519 only)"
)

failure = st.sidebar.checkbox(
    "Simulate liboqs failure"
)


if (
    "client" not in st.session_state
    or st.session_state.legacy != legacy
):

    reset_endpoints(legacy)


if st.sidebar.button(
    "Reset demonstration"
):

    reset_endpoints(legacy)


client = st.session_state.client

server = st.session_state.server


with provider_context(failure):

    health = provider_health_report()


available = sum(
    item["available"]
    for item in health.values()
)


col1, col2, col3 = st.columns(3)

col1.metric(
    "Registered mechanisms",
    len(health),
)

col2.metric(
    "Available mechanisms",
    available,
)

col3.metric(
    "Unavailable mechanisms",
    len(health) - available,
)


st.subheader(
    "1. Runtime provider health"
)

health_rows = [
    {
        "Algorithm": algorithm,
        "Status": item["status"],
    }
    for algorithm, item in health.items()
]

st.dataframe(
    health_rows,
    use_container_width=True,
    hide_index=True,
)


st.subheader(
    "2. Application communication"
)

application = st.selectbox(
    "Select application",
    list(HANDLERS),
)

payload = sample_payload(
    application
)

st.write("Application request")

st.json(payload)


aead = st.selectbox(
    "Authenticated encryption",
    [
        "AES-256-GCM",
        "CHACHA20-POLY1305",
    ],
)


if st.button(
    "Execute secure application request",
    type="primary",
):

    try:

        with provider_context(failure):

            result = exchange(
                client,
                server,
                application,
                payload,
                client_aeads=(aead,),
                server_aeads=(aead,),
            )

    except Exception as exc:

        result = {
            "status": "FAILED",
            "reason": str(exc),
        }

    st.session_state.history.append(
        {
            "application": application,
            **result,
        }
    )

    if result["status"] == "SUCCESS":

        st.success(
            "Encrypted communication successful"
        )

    else:

        st.error(
            result.get(
                "reason",
                "Communication rejected or failed",
            )
        )

    st.json(result)


st.divider()

st.subheader(
    "3. Simulated security advisories"
)

advisories = {
    "SIM-001": "X25519 deprecation",
    "SIM-002": "ML-KEM-768 vulnerability",
    "SIM-003": "ML-KEM family prohibition",
    "SIM-004": "liboqs provider vulnerability",
    "SIM-005": "ECDH quantum risk",
}

event_id = st.selectbox(
    "Select simulated advisory",
    list(advisories),
    format_func=lambda value: (
        f"{value}: {advisories[value]}"
    ),
)

target = st.radio(
    "Apply advisory to",
    ["Client", "Server", "Both"],
    horizontal=True,
)


if st.button(
    "Apply simulated security advisory"
):

    event = get_advisory(
        event_id
    )

    assessments = {}

    if target in ("Client", "Both"):

        assessments["client"] = (
            client.process_threat(
                event,
                authorized=True,
            )
        )

    if target in ("Server", "Both"):

        assessments["server"] = (
            server.process_threat(
                event,
                authorized=True,
            )
        )

    st.session_state.last_assessment = (
        assessments
    )


if st.session_state.last_assessment:

    st.json(
        st.session_state.last_assessment
    )


st.divider()

st.subheader(
    "4. Effective security policies"
)

left, right = st.columns(2)


with left:

    st.markdown("**Client**")

    st.json(
        client.get_effective_policy()
    )

    st.write(
        "Blocked algorithms"
    )

    st.json(
        sorted(
            client.get_blocked_algorithms()
        )
    )


with right:

    st.markdown("**Server**")

    st.json(
        server.get_effective_policy()
    )

    st.write(
        "Blocked algorithms"
    )

    st.json(
        sorted(
            server.get_blocked_algorithms()
        )
    )


st.divider()

st.subheader(
    "5. Communication history"
)

history = st.session_state.history

if history:

    rows = []

    for index, result in enumerate(
        history,
        1,
    ):

        rows.append(
            {
                "Request": index,
                "Application": result["application"],
                "Status": result["status"],
                "Algorithm": result.get(
                    "algorithm",
                    "-",
                ),
                "AEAD": result.get(
                    "aead",
                    "-",
                ),
                "Reason": result.get(
                    "reason",
                    "",
                ),
            }
        )

    st.dataframe(
        list(reversed(rows)),
        use_container_width=True,
        hide_index=True,
    )

    st.download_button(
        "Export demonstration history",
        data=json.dumps(
            history,
            indent=4,
        ),
        file_name="application_history.json",
        mime="application/json",
    )

else:

    st.info(
        "Execute an application request to "
        "populate the communication history."
    )