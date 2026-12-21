# pimatika-cli

Sign and verify Workload Permits, judge an egress request against one, verify
workload digests before launch, and create and verify offline proof bundles.

```sh
pimatika-cli sign-permit --permit permit.draft.yaml --out permit.yaml
echo '{"workload_id":"my-agent","target":"https://api.github.com","method":"GET","payload_kb":2,"purpose":"fetch reference data","data_class":"public"}' \
  | pimatika-cli check --permit permit.yaml
```

`check` prints an `EgressDecision` and exits 0 whenever it succeeds in judging,
a deny included: read `event_type`, never the exit status. Each decision is
written to a chain-linked evidence log, `.pimatika/evidence/pimatika-egress.jsonl`
by default.

- **Getting started** — <https://docs.pimatika.dev/GETTING-STARTED/>
- **Reference** — <https://docs.pimatika.dev/REFERENCE/>
- Prebuilt binaries for Linux, Windows and macOS, and Homebrew
  (`brew install kionowo/pimatika/pimatika`), come with each
  [release](https://github.com/kionowo/pimatika/releases/latest).

## Licence

Business Source License 1.1, converting to Apache-2.0 on 2030-12-23. See
`LICENSE` for the exact terms.
