"""pimatika-kubernetes — a signed permit's destinations as cluster egress policies.

    from pimatika_kubernetes import permit_to_policies

    export = permit_to_policies(open("permit.yaml").read(), namespace="inference",
                             pod_selector={"app": "infer"})
    export.cilium        # CiliumNetworkPolicy, as a dict
    export.kubernetes    # NetworkPolicy, or None when a hostname prevents it
    export.left_out      # what was not written, each with a stable reason

The translation itself is the naZelo projection's (``pimatika_nazelo``): one
parser for a contract's target, so the sandbox and the cluster cannot disagree
on what a manifest allows.
"""

from __future__ import annotations

from pimatika_kubernetes.export import (
    DEFAULT_DNS_SELECTOR,
    Export,
    LeftOut,
    permit_to_policies,
    translation_to_policies,
)

__version__ = "0.1.1"
__all__ = [
    "DEFAULT_DNS_SELECTOR",
    "Export",
    "LeftOut",
    "permit_to_policies",
    "translation_to_policies",
]
