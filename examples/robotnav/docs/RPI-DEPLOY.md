# Running robotnav on a Raspberry Pi (incl. an old Pi 3)

**A Pi is NOT required** — robotnav runs on any x86 laptop, which is enough to
demonstrate the proof plane. The Pi only adds "runs on a real edge device"
credibility (theatre, not proof). But if you want it, here is the verified
deployment story, including an **old Pi 3** you may already own.

## Verified feasibility (checked, not guessed)

| Piece | Status |
|---|---|
| Rust binaries (`litatoli`, `pimatika-cli`) | cross-compiled to **aarch64**, verified `ELF64 AArch64` |
| glibc trap | binaries built the normal way need **GLIBC_2.39**; Pi OS Bookworm ships **2.36** → would fail. **Fixed with a fully static musl build** (0 dynamic libs, 0 GLIBC reqs) → runs on any aarch64 Linux |
| onnxruntime | **225 aarch64 manylinux wheels** on PyPI → `pip install onnxruntime` works on a 64-bit Pi OS |
| Python engine + stdlib server + PIL | pure Python, cross-platform |

## Build the portable static binaries (on your dev machine)

```bash
sudo apt-get install -y gcc-aarch64-linux-gnu
rustup target add aarch64-unknown-linux-musl
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=aarch64-linux-gnu-gcc
export CC_aarch64_unknown_linux_musl=aarch64-linux-gnu-gcc

# in the litatoli repo:
cargo build --release -p litatoli-cli  --target aarch64-unknown-linux-musl
# in the pimatika repo:
cargo build --release -p pimatika-cli  --target aarch64-unknown-linux-musl
```

The two static binaries (~5 MB and ~3 MB) drop onto the Pi and just run — no
glibc, no shared libs.

## On the Pi

1. **Flash 64-bit Raspberry Pi OS.** Required: onnxruntime has no 32-bit ARM
   wheels. A Pi 3 is ARMv8, so 64-bit is supported (the default Pi 3 image is
   often 32-bit — use the 64-bit one).
2. `pip install numpy onnxruntime pillow blake3 pyyaml`
3. Copy the two static binaries; point `run.sh` at them
   (`LITATOLI_BIN=/path/litatoli PIMATIKA_CLI=/path/pimatika-cli`).
4. `./run.sh` and open the UI from your laptop at `http://<pi-ip>:8080`.

## Pi 3 expectations

- **Speed**: Cortex-A53 @ 1.2 GHz, no accelerator → SSD-MobileNet inference is
  ~1–3 s/frame (vs 28–125 ms on x86). Fine here: the demo **replays** frames,
  it is not real-time. Sealing (BLAKE3 + Ed25519, static Rust) stays fast.
- **RAM**: 1 GB is tight but workable for one stream (the model is 29 MB); add
  a little swap if needed.
- **Cost**: €0 if you already have the Pi 3.

If you want a modern edge board on camera later, a **Pi 5 4 GB + USB-C PD
supply + microSD (~€80)** is plenty — the NVMe/cooler (~€260 kit) only buys
real-time speed and clean benchmark numbers, neither needed for the usefulness
demo.
