# robotnav — sealed sense-and-avoid

![robotnav film — CARLA simulator (publish-safe)](docs/robotnav-film-carla-1920x1080.gif)

*Synthetic **CARLA** driving footage (MIT-licensed → rights-clean, publish-safe):
vehicles/pedestrians detected → `AVOID`/`CLEAR`, each perception sealed; the
auditor verifies the bundle offline (green), then one flipped byte breaks it
(red). Frames: [`yunusskeete/Carla-COCO-Object-Detection-Dataset`](https://huggingface.co/datasets/yunusskeete/Carla-COCO-Object-Detection-Dataset)
(MIT), rendered in [CARLA](https://carla.org).*

```bash
python3 fetch_carla_dataset.py                                        # MIT CARLA frames
FRAMES_DIR=frames_carla RUN_DIR=run-carla SCORE=0.4 ./run.sh
# or generate your own on a GPU machine with a running CARLA server:
python3 carla_capture.py --out frames_carla --n 24
```

## Verify it yourself (no trust in us required)

A ready-made proof bundle is committed at
[`sample-bundle/`](sample-bundle/): 15 sealed inferences over the frames
`fetch_assets.py` pulls, plus a Merkle checkpoint. The model artifact is
omitted — its digest is still cross-checked. Pin the
demo root key and verify it two independent ways:

```bash
ROOT=28d652e665386e7fcbd8ae1eaf2961dcb42d11ce67b46ae2db5f20a199e239d7

# 1) the Rust CLI (this repo)
pimatika-cli verify-bundle --bundle sample-bundle --trust-anchor $ROOT

# 2) the INDEPENDENT verifier — ~1,900 lines of Python, zero pimatika/litatoli
#    code, just `pip install blake3 cryptography pyyaml` (and `idna` for a
#    contract with an international host)
python3 ../../tools/verify_bundle.py sample-bundle --root $ROOT
```

**Freshness (optional, tier-2).** Offline verification proves *integrity &
provenance*. To also prove *freshness* (that no later evidence was truncated by
rolling the log back to an earlier checkpoint — which an offline bundle cannot
detect on its own), publish each checkpoint head to a **witness** and check it:

```bash
# producer: after the checkpoint, publish the head (file, self-hosted HTTP, or
# managed litatoli-saas — your choice of whom to trust for freshness)
WITNESS=file:/shared/witness.log ./run.sh --no-serve   # run.sh submits the head
# auditor: reject rollback by comparing against the witnessed latest head.
# The head is that run's, so verify that run's bundle (run/bundle, or
# $RUN_DIR/bundle), with that run's root key — not sample-bundle, whose head
# was never submitted.
pimatika-cli verify-bundle --bundle run/bundle --trust-anchor <run_root_hex> \
  --witness file:/shared/witness.log --witness-pubkey <witness_hex>
python3 ../../tools/verify_bundle.py run/bundle --root <run_root_hex> \
  --witness file:/shared/witness.log
```

For a `file:` witness, `<witness_hex>` is the public key of the reader's own
Ed25519 key, which signs and checks the registry; the Python verifier takes no
pin for it (BUNDLE-FORMAT §5.1).

A rolled-back bundle is *behind* the witness and both verifiers reject it.
See [`docs/BUNDLE-FORMAT.md`](../../docs/BUNDLE-FORMAT.md) §5 for the two tiers.

On `sample-bundle`, both verifiers return green. Then flip any byte — in `evidence.jsonl`, `permit.yaml` or
`registry.json` — and both turn red. The two implementations were built from
the format specs ([`docs/BUNDLE-FORMAT.md`](../../docs/BUNDLE-FORMAT.md),
litatoli `docs/FORMAT.md`) and agree on real bundles: trust rests on the
format and the math, not on the tool that produced the evidence.

The proof plane is footage-agnostic — `fetch_visdrone.py` (aerial) and
`fetch_assets.py` (COCO street) also work locally. But those datasets are
research-/non-commercial-licensed, so their films are **not** shipped here and
**must not** be published. See [`docs/CREDITS.md`](docs/CREDITS.md). **For
anything public, use the CARLA film or your own footage.**

A **real, useful shape** of the proof plane: a navigation *sense-and-avoid*
loop. A real ONNX detector runs on real footage; every perception makes an
`AVOID`/`CLEAR` decision that is sealed into the litatoli evidence chain,
anchored to the signed permit. A 3-panel web UI plays it back and lets an auditor
verify the exported bundle offline — then flip one byte and watch it fail.

> **No robot required.** The proof plane seals inferences regardless of whether
> a motor spins — the physical robot is theatre, not proof. Here the model runs
> on **real footage** (COCO frames by default; drop a VisDrone / KITTI / MOT
> folder in `frames/` for the aerial or driving look). A sub-100€ RPi rover is
> an optional phase-2 showpiece, not a prerequisite.

> **Honesty line (non-negotiable, on screen):** this proves **provenance** —
> that *this model, on this frame, produced this decision, tied to the signed
> build*. It does **not** prove the decision is correct or safe.

## Run

```bash
# binaries: PIMATIKA_CLI and LITATOLI_BIN, else target/release (then target/debug)
#   of ../.. (pimatika) and ../../../../_LITATOLI/litatoli, else PATH
# python deps: numpy onnxruntime pillow blake3 pyyaml
./run.sh                 # fetch assets, build a signed sealed run + bundle, serve the UI
#   open http://localhost:8080  (on the RPi)  or  http://<pi-ip>:8080  (from a laptop)
LOOPS=20 PORT=9000 ./run.sh     # longer replay, custom port
./run.sh --no-serve             # build the run + bundle only
```

## What run.sh does (the full P1–P9 story in one app)

1. A **root** key signs a **key registry** authorizing a permit-signer key and an
   evidence-signer key (rotation-ready — P6/P7).
2. Signs the **permit**, binding `model_digest` to the SSD-MobileNet ONNX (P1).
3. **perceive_seal.py** replays real frames → SSD detection → `AVOID`/`CLEAR`
   → seals each perception (input/output hashes, decision, detections) into the
   chain, and writes an annotated frame + a UI event (P2).
4. Appends a **Merkle checkpoint** over the run (P9).
5. Assembles a portable **bundle** (permit + evidence + registry + model — P8).
6. Serves the UI. The auditor panel pins **only the root**, no secret.

## The 3 panels

| Panel | What it shows |
|---|---|
| **Perception** | the annotated frame (boxes + `AVOID`/`CLEAR` banner), playback controls |
| **Evidence chain** | each sealed perception as it plays — seq, decision, input/output hashes, sealed ✓; live counters |
| **Auditor** | **Verify bundle** → 5 green checks (registry, permit, chain, cross_anchor, head_checkpoint), no secret used; **Tamper a byte** → the same verifier turns it RED |

## Files

| File | Role |
|---|---|
| `fetch_assets.py` | pull SSD-MobileNet ONNX + real frames |
| `perceive_seal.py` | the engine: frame → detect → decide → seal → annotate + event |
| `make_permit.py` | robotnav permit (model_digest = the SSD onnx) |
| `server.py` | stdlib HTTP server (zero extra deps): UI + `/api/run` + `/api/audit` |
| `web/` | the 3-panel UI (self-contained) |
| `run.sh` | orchestration (keys → registry → sign → seal → checkpoint → bundle → serve) |

## Trust boundary

The wrapper is the cooperative host: the chain proves the **integrity of what
was recorded, not the exhaustiveness of recording**. Closing that gap is the
enforcement axis — running the workload inside a naZelo sandbox, where the
manifest becomes the kernel's egress allow-list. Out of scope here: this
example is about what a chain records, not about who can decline to record.
