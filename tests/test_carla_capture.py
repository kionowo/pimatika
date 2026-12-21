"""The CARLA capture client, driven against a fake server.

The GPU is what CARLA needs to RENDER. `carla_capture.py` renders nothing — its
own docstring calls it "the thin client". It opens a connection, spawns actors,
ticks a world, converts an image buffer and writes JPEGs. All of that is
pimatika's code, and none of it needs a simulator.

So `carla` is replaced at the import boundary, exactly as `socket.getaddrinfo`
and `urllib.request` are replaced elsewhere here. What that cannot check is
CARLA's own rendering, which was never ours to check.

What it does check is the part that would be invisible if it were wrong: the
BGRA-to-RGB conversion. Swap the channel order and every captured frame has
red and blue exchanged. The detector still finds cars, the film still looks
like a film, and nothing anywhere reports a problem.
"""

from __future__ import annotations

import importlib.util
import pathlib
import sys
import types

import pytest

_CAPTURE = (
    pathlib.Path(__file__).resolve().parent.parent
    / "examples" / "robotnav" / "carla_capture.py"
)

# A pixel whose channels are all different, so a swapped order cannot pass.
BGRA_PIXEL = (200, 30, 60, 255)
EXPECTED_RGB = (60, 30, 200)


def build_fake_carla(spawn_points: int = 60, tick_raises_at: int | None = None):
    """A stand-in for the `carla` client package.

    Only the calls carla_capture.py actually makes are implemented; anything
    else would be inventing an API contract rather than mirroring one.
    """
    module = types.ModuleType("carla")
    state = types.SimpleNamespace()

    class Settings:
        def __init__(self):
            self.synchronous_mode = False
            self.fixed_delta_seconds = None

    class WorldSettings:
        def __init__(self, sync, delta):
            self.synchronous_mode = sync
            self.fixed_delta_seconds = delta

    class Location:
        def __init__(self, **kw):
            self.kw = kw

    class Transform:
        def __init__(self, location=None):
            self.location = location

    class Blueprint:
        def __init__(self, ident):
            self.id = ident
            self.attributes = {}

        def set_attribute(self, key, value):
            self.attributes[key] = value

    class CapturedImage:
        def __init__(self, width, height):
            self.width, self.height = width, height
            self.raw_data = bytes(BGRA_PIXEL) * (width * height)

    class Actor:
        def __init__(self, blueprint, world):
            self.blueprint, self.world = blueprint, world
            self.destroyed = False
            self.autopilot = False

        def set_autopilot(self, on, port=None):
            self.autopilot = on

        def listen(self, callback):
            self.world.cameras.append((self, callback))

        def destroy(self):
            self.destroyed = True

    class BlueprintLibrary:
        def filter(self, pattern):
            return [Blueprint("vehicle.tesla.model3"), Blueprint("vehicle.audi.a2")]

        def find(self, ident):
            bp = Blueprint(ident)
            state.camera_blueprint = bp
            return bp

    class Map:
        def get_spawn_points(self):
            return [f"spawn-{i}" for i in range(spawn_points)]

    class World:
        def __init__(self):
            self.settings = Settings()
            self.applied: list[tuple] = []
            self.actors: list[Actor] = []
            self.cameras: list[tuple] = []
            self.ticks = 0

        def get_blueprint_library(self):
            return BlueprintLibrary()

        def get_settings(self):
            return self.settings

        def apply_settings(self, settings):
            self.applied.append((settings.synchronous_mode, settings.fixed_delta_seconds))

        def get_map(self):
            return Map()

        def try_spawn_actor(self, blueprint, spawn_point):
            actor = Actor(blueprint, self)
            self.actors.append(actor)
            return actor

        def spawn_actor(self, blueprint, transform=None, attach_to=None):
            actor = Actor(blueprint, self)
            self.actors.append(actor)
            return actor

        def tick(self):
            self.ticks += 1
            if tick_raises_at is not None and self.ticks == tick_raises_at:
                raise RuntimeError("the simulator went away")
            width = int(state.camera_blueprint.attributes.get("image_size_x", 4))
            height = int(state.camera_blueprint.attributes.get("image_size_y", 3))
            for _, callback in self.cameras:
                callback(CapturedImage(width, height))

    class TrafficManager:
        def __init__(self):
            self.synchronous = None

        def set_synchronous_mode(self, on):
            self.synchronous = on

        def get_port(self):
            return 8000

    class Client:
        def __init__(self, host, port):
            state.host, state.port = host, port
            self.world = World()
            self.traffic_manager = TrafficManager()
            state.world = self.world
            state.traffic_manager = self.traffic_manager

        def set_timeout(self, seconds):
            state.timeout = seconds

        def get_world(self):
            return self.world

        def get_trafficmanager(self):
            return self.traffic_manager

    module.Client = Client
    module.WorldSettings = WorldSettings
    module.Transform = Transform
    module.Location = Location
    return module, state


def capture(monkeypatch, tmp_path, *, argv_extra=(), spawn_points=60, tick_raises_at=None):
    """Load carla_capture.py against a fake server and run main()."""
    fake, state = build_fake_carla(spawn_points, tick_raises_at)
    monkeypatch.setitem(sys.modules, "carla", fake)

    spec = importlib.util.spec_from_file_location("carla_capture", _CAPTURE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    out = tmp_path / "frames_carla"
    monkeypatch.setattr(
        sys, "argv",
        ["carla_capture.py", "--out", str(out), "--n", "3", "--every", "2",
         "--width", "8", "--height", "6", *argv_extra],
    )
    return module, state, out


def frames(out: pathlib.Path) -> list[pathlib.Path]:
    return sorted(out.glob("*.jpg"))


# ── The conversion nobody would notice ──────────────────────────────────────


def test_the_saved_pixels_are_rgb_not_bgr(monkeypatch, tmp_path):
    # CARLA hands over BGRA; PIL expects RGB. Reversing the wrong way, or
    # forgetting to reverse, exchanges red and blue in every frame the demo
    # ever publishes. The detector still finds cars, the film still looks like
    # a film, and no check anywhere fires.
    from PIL import Image

    module, _, out = capture(monkeypatch, tmp_path)
    assert module.main() == 0

    image = Image.open(frames(out)[0]).convert("RGB")
    got = image.getpixel((image.width // 2, image.height // 2))
    # JPEG is lossy; the channels are 170 apart, so the tolerance is generous
    # and still cannot let a swap through.
    assert all(abs(a - b) < 25 for a, b in zip(got, EXPECTED_RGB)), (
        f"a BGRA pixel {BGRA_PIXEL} was saved as RGB {got}, expected ~{EXPECTED_RGB} "
        "— the channel order is wrong"
    )


def test_the_frame_keeps_the_requested_size(monkeypatch, tmp_path):
    from PIL import Image

    module, state, out = capture(monkeypatch, tmp_path)
    assert module.main() == 0
    assert state.camera_blueprint.attributes["image_size_x"] == "8"
    assert state.camera_blueprint.attributes["image_size_y"] == "6"
    assert Image.open(frames(out)[0]).size == (8, 6)


# ── How many frames, and how often ──────────────────────────────────────────


def test_it_saves_exactly_the_number_of_frames_asked_for(monkeypatch, tmp_path):
    module, _, out = capture(monkeypatch, tmp_path, argv_extra=("--n", "5"))
    assert module.main() == 0
    assert [f.name for f in frames(out)] == [f"frame_{i:03d}.jpg" for i in range(5)]


def test_it_keeps_one_frame_every_n_ticks(monkeypatch, tmp_path):
    # `--every` is what spaces the film out; capturing every tick would give
    # 24 near-identical frames of the same instant.
    module, state, out = capture(monkeypatch, tmp_path, argv_extra=("--n", "4", "--every", "5"))
    assert module.main() == 0
    assert len(frames(out)) == 4
    assert state.world.ticks == 20, (
        f"4 frames every 5 ticks should have taken 20 ticks, took {state.world.ticks}"
    )


# ── Leaving the world as it was found ───────────────────────────────────────


def test_the_world_is_put_back_the_way_it_was(monkeypatch, tmp_path):
    # The client switches the server to synchronous mode to get evenly spaced
    # frames. Leaving it there wedges someone else's simulator: every client
    # afterwards waits for a tick that nobody sends.
    module, state, _ = capture(monkeypatch, tmp_path)
    assert module.main() == 0

    assert state.world.applied[0] == (True, 0.05), state.world.applied
    assert state.world.applied[-1] == (False, None), (
        f"the world was left in synchronous mode: {state.world.applied}"
    )
    assert state.traffic_manager.synchronous is False


def test_every_actor_it_spawned_is_removed(monkeypatch, tmp_path):
    # Traffic, the ego vehicle and the camera all persist in the server until
    # destroyed. A capture run that leaks them fills the map a little more
    # every time.
    module, state, _ = capture(monkeypatch, tmp_path, argv_extra=("--traffic", "5"))
    assert module.main() == 0
    survivors = [a for a in state.world.actors if not a.destroyed]
    assert survivors == [], f"{len(survivors)} actors left behind in the world"
    assert len(state.world.actors) == 7, "5 traffic + ego + camera"


def test_a_simulator_that_disappears_still_leaves_the_world_restored(monkeypatch, tmp_path):
    # The failure that matters: the run dies in the middle. The settings must
    # still go back and the actors must still be destroyed, or a crash costs
    # the user their server.
    module, state, _ = capture(monkeypatch, tmp_path, tick_raises_at=3)
    with pytest.raises(RuntimeError, match="simulator went away"):
        module.main()

    assert state.world.applied[-1] == (False, None), "a crash left the world synchronous"
    assert state.traffic_manager.synchronous is False
    assert all(a.destroyed for a in state.world.actors), "a crash leaked actors"


# ── Maps smaller than the request ───────────────────────────────────────────


def test_more_traffic_than_the_map_can_hold_is_capped_not_crashed(monkeypatch, tmp_path):
    # An uncapped `spawns[args.traffic]` would raise a bare IndexError — after
    # dozens of vehicles are already placed in the world. CARLA's smaller towns
    # have far fewer spawn points than the default --traffic 40.
    module, state, out = capture(
        monkeypatch, tmp_path, argv_extra=("--traffic", "40"), spawn_points=12
    )
    assert module.main() == 0
    assert len(frames(out)) == 3
    # 11 traffic vehicles (12 spawn points, one kept for the ego) + ego + camera
    assert len(state.world.actors) == 13, [a.blueprint.id for a in state.world.actors]


def test_a_map_with_a_single_spawn_point_still_captures(monkeypatch, tmp_path):
    # The floor of the same rule: no traffic, but the ego vehicle gets the one
    # place there is, and the run produces its film.
    module, state, out = capture(
        monkeypatch, tmp_path, argv_extra=("--traffic", "40"), spawn_points=1
    )
    assert module.main() == 0
    assert len(frames(out)) == 3
    assert len(state.world.actors) == 2, "ego + camera only"


def test_a_map_with_no_spawn_points_is_reported_not_crashed(monkeypatch, tmp_path, capsys):
    module, state, out = capture(monkeypatch, tmp_path, spawn_points=0)
    assert module.main() == 2
    assert "no spawn points" in capsys.readouterr().err
    assert frames(out) == []
    # Even on this path the world must be handed back unchanged.
    assert state.world.applied[-1] == (False, None)
