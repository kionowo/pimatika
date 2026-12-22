#!/usr/bin/env python3
"""Capture a driving sequence from a running CARLA server into robotnav frames.

CARLA (https://carla.org, MIT) is a photorealistic autonomous-driving
simulator. The footage YOU generate is yours — no third-party image rights,
no GDPR concern (synthetic scenes, no real people). Runs on a machine with a
GPU (CARLA needs one); this script is the thin client.

Setup (on your GPU machine):
  1. Download a CARLA packaged release (e.g. CARLA_0.9.15.tar.gz), extract.
  2. Start the server:   ./CarlaUE4.sh -RenderOffScreen        (or windowed)
  3. Match the client:   pip install carla==0.9.15 numpy pillow
  4. Run this:           python3 carla_capture.py --out frames_carla --n 24
  5. Make the film:      FRAMES_DIR=frames_carla RUN_DIR=run-carla SCORE=0.4 ./run.sh

The SSD-MobileNet detector reads CARLA vehicles/pedestrians as cars/persons →
real AVOID/CLEAR decisions on synthetic-but-industrial footage.
"""

import argparse
import sys
import time
from pathlib import Path

try:
    import carla
except ImportError:
    sys.exit("`pip install carla==<your server version>` first (and start CarlaUE4.sh).")
import numpy as np
from PIL import Image


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--host", default="localhost")
    ap.add_argument("--port", type=int, default=2000)
    ap.add_argument("--out", default="frames_carla")
    ap.add_argument("--n", type=int, default=24, help="frames to capture")
    ap.add_argument("--width", type=int, default=1280)
    ap.add_argument("--height", type=int, default=720)
    ap.add_argument("--traffic", type=int, default=40, help="background vehicles")
    ap.add_argument("--every", type=int, default=8, help="capture 1 frame every N sim ticks")
    args = ap.parse_args()

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    client = carla.Client(args.host, args.port)
    client.set_timeout(15.0)
    world = client.get_world()
    bl = world.get_blueprint_library()

    # Deterministic, evenly-spaced frames via synchronous mode.
    settings = world.get_settings()
    original = carla.WorldSettings(settings.synchronous_mode,
                                   settings.fixed_delta_seconds)
    settings.synchronous_mode = True
    settings.fixed_delta_seconds = 0.05
    world.apply_settings(settings)

    tm = client.get_trafficmanager()
    tm.set_synchronous_mode(True)

    actors = []
    try:
        spawns = world.get_map().get_spawn_points()
        if not spawns:
            print("this map offers no spawn points — nothing can be placed in it",
                  file=sys.stderr)
            return 2
        # background traffic
        vbps = [b for b in bl.filter("vehicle.*")]
        import random
        random.shuffle(spawns)
        # One spawn point is the ego vehicle's; the rest may carry traffic.
        # Asking for more than the map holds would raise a bare IndexError —
        # and only after dozens of vehicles had already been spawned into
        # someone's world. Cap the request at what the map can hold.
        traffic = min(args.traffic, len(spawns) - 1)
        if traffic < args.traffic:
            print(f"  map has {len(spawns)} spawn points; capping traffic at {traffic}")
        for sp in spawns[:traffic]:
            v = world.try_spawn_actor(random.choice(vbps), sp)
            if v:
                v.set_autopilot(True, tm.get_port())
                actors.append(v)

        # ego vehicle + camera
        ego = world.spawn_actor(bl.filter("vehicle.*")[0], spawns[traffic])
        ego.set_autopilot(True, tm.get_port())
        actors.append(ego)

        cam_bp = bl.find("sensor.camera.rgb")
        cam_bp.set_attribute("image_size_x", str(args.width))
        cam_bp.set_attribute("image_size_y", str(args.height))
        cam_bp.set_attribute("fov", "90")
        cam = world.spawn_actor(
            cam_bp, carla.Transform(carla.Location(x=1.6, z=1.7)), attach_to=ego)
        actors.append(cam)

        buf = {}
        cam.listen(lambda img: buf.__setitem__("last", img))

        saved = 0
        tick = 0
        while saved < args.n:
            world.tick()
            tick += 1
            if tick % args.every != 0 or "last" not in buf:
                continue
            img = buf["last"]
            arr = np.frombuffer(img.raw_data, dtype=np.uint8)
            arr = arr.reshape((img.height, img.width, 4))[:, :, :3][:, :, ::-1]  # BGRA->RGB
            Image.fromarray(arr).save(out / f"frame_{saved:03d}.jpg", "JPEG", quality=88)
            saved += 1
            print(f"  frame {saved}/{args.n}")

        print(f"done -> {out} ({saved} frames)")
        return 0
    finally:
        for a in reversed(actors):
            try:
                a.destroy()
            except Exception:
                pass
        settings.synchronous_mode = original.synchronous_mode
        settings.fixed_delta_seconds = original.fixed_delta_seconds
        world.apply_settings(settings)
        tm.set_synchronous_mode(False)


if __name__ == "__main__":
    time.sleep(0)  # no-op; keeps import time explicit
    sys.exit(main())
