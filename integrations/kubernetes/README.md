# pimatika-kubernetes

Write a **signed permit's** egress as a policy your Kubernetes cluster enforces: a
`CiliumNetworkPolicy`, or a plain `NetworkPolicy` when the manifest names only
addresses.

A pod has no naZelo sandbox around it. The network plugin on its node decides
which packets leave, so that is where the manifest has to go. This package
writes it there, from the same signed document Pimatika judges with.

```bash
python -m pimatika_kubernetes permit.yaml -n inference -l app=infer | kubectl apply -f -
```

Shown condensed; the command writes the same policy in block style:

```yaml
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: pimatika-egress
  namespace: inference
  labels: {app.kubernetes.io/managed-by: pimatika}
  annotations: {pimatika.dev/permit-digest: "blake3:98cd13…"}
spec:
  endpointSelector: {matchLabels: {app: infer}}
  egress:
  - toEndpoints: [{matchLabels: {k8s:io.kubernetes.pod.namespace: kube-system, k8s:k8s-app: kube-dns}}]
    toPorts: [{ports: [{port: "53", protocol: ANY}], rules: {dns: [{matchName: api.anthropic.com}]}}]
  - toFQDNs: [{matchName: api.anthropic.com}]
    toPorts: [{ports: [{port: "443", protocol: TCP}]}]
```

On stderr it prints what stays enforced in-process and what was left out of
the policy asked for — a hostname is in the Cilium policy, so it is reported
as `left out [hostname_needs_fqdn_policy]` only with `--format kubernetes`. Exit
status: 0 when the policy asked for was written, 1 when it was not (a hostname
with `--format kubernetes`, or nothing compiled), 2 when the permit does not
verify or an argument is wrong.

## Which policy, and when

| policy | written when | carries |
|---|---|---|
| `CiliumNetworkPolicy` (default) | at least one contract compiles | names (`toFQDNs`), addresses (`toCIDR`), port and transport |
| `NetworkPolicy` (`--format kubernetes`) | **every** destination is a literal IP | addresses (`ipBlock`), port and transport |

**A NetworkPolicy does not know names**, so a manifest with a hostname gets
none, and the command exits 1 with `hostname_needs_fqdn_policy`. Leaving the
name out would cut the pod off from a destination the permit allows. Opening
`0.0.0.0/0` for it would allow everything. Neither is what was signed.

**DNS is opened for the manifest's names only.** Cilium learns a name's
addresses by reading the pod's DNS answers, so the pod must be able to ask. The
policy lets it ask the cluster resolver for the names the permit grants, and
nothing else: a resolver open to any name is a channel out of the cluster. A
cluster whose resolver does not carry `k8s-app: kube-dns` in `kube-system`
names its own with `--dns-selector` (repeatable, Cilium label form).

Either policy denies by default: once a policy selects a pod for egress,
Kubernetes and Cilium drop what no policy names.

## What is left out, and how you know

Each item has a stable `reason`, printed as `left out [reason]: …`:

| reason | what happened |
|---|---|
| `contract_not_compiled` | the contract could not be translated exactly — a wildcard host, a host whose canonical form only the engine can give (Unicode, percent-encoded, a numeric IPv4 spelling), a scheme whose transport is unknown. It stays enforced in-process only |
| `hostname_needs_fqdn_policy` | a NetworkPolicy was asked for and this destination is a name |
| `no_target_compiled` | no contract compiled; no policy is written, because an empty egress policy cuts the pod off |

Method, payload ceiling, purpose and data class are never in either policy.
They are listed as still enforced in-process by Pimatika, as the naZelo
projection lists them.

## What it shares, and what it refuses

The contract parser is `pimatika-nazelo`'s, imported rather than copied, so a
sandbox and a cluster read a manifest the same way: same schemes, same default
ports, same transports, same refusals.

The verification is the same too. Before reading a single contract, the
`pimatika` binding checks the permit's signature, refuses a draft and requires
`default_policy: DENY`. Without the binding, nothing is written. A cluster
policy derived from a file anyone can edit would let them widen what the pod
reaches.

An empty `--selector` is refused: it would select every pod in the namespace.

## What it does not do

It writes the policy and does not apply it: `kubectl apply` is yours, under
your cluster's own review. The guarantee is then your network plugin's, and it
lasts as long as nobody with rights on the namespace edits or deletes the
policy. The `pimatika.dev/permit-digest` annotation says which signed manifest a
policy came from, so a drift between the two can be checked.

The output is checked against the official schemas (`kubeconform -strict`, the
Kubernetes API and Cilium's CRD). It has not been applied to a running cluster
by this repository's tests.

## Install

**Not on PyPI in 0.1.0**, and not attached to the release: install it from a
checkout of this repository, on CPython 3.12, after `pimatika-nazelo` (which
brings the `pimatika` binding that `[verify]` names):

```bash
pip install pimatika-nazelo
pip install "./integrations/kubernetes[verify]"
```

```python
from pimatika_kubernetes import permit_to_policies

export = permit_to_policies(open("permit.yaml").read(), namespace="inference",
                         pod_selector={"app": "infer"})
export.cilium, export.kubernetes, export.left_out
```
