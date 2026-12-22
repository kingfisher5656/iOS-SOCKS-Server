"""Silent audio background keepalive for a-Shell / a-Shell mini on iOS.

Adapted from BariStore's device-proven `baristore/awake.py`:
- a-Shell and a-Shell mini declare the `audio` background mode in Info.plist,
  and Python runs directly inside a-Shell's process.
- Using ctypes to call AVFoundation (`AVAudioSession` + `AVAudioEngine` +
  `AVAudioPlayerNode`), we play a looping 1-second zeroed PCM buffer (pure
  silence) under `AVAudioSessionCategoryPlayback` with
  `AVAudioSessionCategoryOptionMixWithOthers`.
- Mixing with others ensures other apps' audio keeps playing uninterrupted
  and no Now Playing media widget appears on the Lock Screen or Control Center.
- A watchdog checks every 2 seconds if another app (phone call, Siri, etc.)
  interrupted the audio session and restarts playback; if the audio route or
  sample rate changed (e.g. AirPods connected/disconnected), the engine is
  cleanly rebuilt.
- On shutdown, the previous AVAudioSession category is restored with
  `AVAudioSessionSetActiveOptionNotifyOthersOnDeactivation`.
- Outside iOS (macOS, Linux, tests), `AVAudioSession` does not exist and
  keepalive degrades gracefully to inactive.
"""

import ctypes
import logging
import threading
import time
from typing import Any

logger = logging.getLogger("awake")

MIX_WITH_OTHERS = 1  # AVAudioSessionCategoryOptionMixWithOthers
NOTIFY_OTHERS = 1    # AVAudioSessionSetActiveOptionNotifyOthersOnDeactivation
LOOPS = 1            # AVAudioPlayerNodeBufferLoops
ID = ctypes.c_void_p


class UnavailableError(OSError):
    """Permanent platform unavailability (e.g. non-iOS where AVAudioSession doesn't exist)."""


class ObjC:
    """Typed objc_msgSend wrapper using ctypes, with explicit autorelease pools."""

    def __init__(self) -> None:
        try:
            self.lib = ctypes.CDLL("/usr/lib/libobjc.A.dylib")
            ctypes.CDLL("/System/Library/Frameworks/AVFoundation.framework/AVFoundation")
        except OSError as e:
            raise UnavailableError(str(e)) from e
        self.lib.objc_getClass.restype = ID
        self.lib.objc_getClass.argtypes = [ctypes.c_char_p]
        self.lib.sel_registerName.restype = ID
        self.lib.sel_registerName.argtypes = [ctypes.c_char_p]
        self.lib.objc_autoreleasePoolPush.restype = ID
        self.lib.objc_autoreleasePoolPop.argtypes = [ID]
        self.send = ctypes.cast(self.lib.objc_msgSend, ID).value

    def cls(self, name: str) -> int:
        c = self.lib.objc_getClass(name.encode("ascii"))
        if not c:
            raise UnavailableError("Objective-C class %s not available" % name)
        return c

    def call(self, restype: Any, obj: Any, selector: str, *args: tuple[Any, Any]) -> Any:
        fn = ctypes.CFUNCTYPE(restype, ID, ID, *(t for t, _ in args))(self.send)
        return fn(obj, self.lib.sel_registerName(selector.encode("ascii")), *(v for _, v in args))

    def new(self, name: str) -> Any:
        return self.call(ID, self.call(ID, self.cls(name), "alloc"), "init")

    def string(self, text: str) -> Any:
        return self.call(
            ID,
            self.cls("NSString"),
            "stringWithUTF8String:",
            (ctypes.c_char_p, text.encode("utf-8")),
        )

    def pool(self) -> Any:
        return self.lib.objc_autoreleasePoolPush()

    def drain(self, pool: Any) -> None:
        self.lib.objc_autoreleasePoolPop(pool)


class Silence:
    """One AVAudioEngine looping 1 second of silence; restores previous audio
    session category on close()."""

    def __init__(self) -> None:
        o = self.o = ObjC()
        self.session: Any = None
        self.category: Any = None
        self.options: int = 0
        self.engine: Any = None
        self.player: Any = None
        pool = o.pool()
        try:
            self.session = o.call(ID, o.cls("AVAudioSession"), "sharedInstance")
            if not self.session:
                raise OSError("AVAudioSession.sharedInstance returned nil")
            cat = o.call(ID, self.session, "category")
            self.category = o.call(ID, cat, "retain") if cat else None
            self.options = o.call(ctypes.c_ulong, self.session, "categoryOptions")
            if not o.call(
                ctypes.c_bool,
                self.session,
                "setCategory:withOptions:error:",
                (ID, o.string("AVAudioSessionCategoryPlayback")),
                (ctypes.c_ulong, MIX_WITH_OTHERS),
                (ID, None),
            ):
                raise OSError("audio session refused playback category")
            o.call(
                ctypes.c_bool,
                self.session,
                "setActive:error:",
                (ctypes.c_bool, True),
                (ID, None),
            )
            self.engine = o.new("AVAudioEngine")
            self.player = o.new("AVAudioPlayerNode")
            if not (self.engine and self.player):
                raise OSError("failed to allocate AVAudioEngine/AVAudioPlayerNode")
            o.call(None, self.engine, "attachNode:", (ID, self.player))
            mixer = o.call(ID, self.engine, "mainMixerNode")
            form = o.call(ID, mixer, "outputFormatForBus:", (ctypes.c_ulong, 0)) if mixer else None
            frames = int(o.call(ctypes.c_double, form, "sampleRate")) if form else 0
            channels = o.call(ctypes.c_uint32, form, "channelCount") if form else 0
            if not (frames > 0 and channels > 0):
                # Avoid uncaught ObjC exception inside AVAudioEngine.connect which crashes a-Shell.
                raise OSError("no audio output format available")
            o.call(
                None,
                self.engine,
                "connect:to:format:",
                (ID, self.player),
                (ID, mixer),
                (ID, form),
            )
            # Newly initialized AVAudioPCMBuffer samples are zeroed (pure silence).
            buf = o.call(
                ID,
                o.call(ID, o.cls("AVAudioPCMBuffer"), "alloc"),
                "initWithPCMFormat:frameCapacity:",
                (ID, form),
                (ctypes.c_uint32, frames),
            )
            if not buf:
                raise OSError("failed to allocate AVAudioPCMBuffer")
            try:
                o.call(None, buf, "setFrameLength:", (ctypes.c_uint32, frames))
                o.call(
                    None,
                    self.player,
                    "scheduleBuffer:atTime:options:completionHandler:",
                    (ID, buf),
                    (ID, None),
                    (ctypes.c_ulong, LOOPS),
                    (ID, None),
                )
            finally:
                o.call(None, buf, "release")
            self.check()
        except Exception:
            self.close()
            raise
        finally:
            o.drain(pool)

    def check(self) -> bool:
        """Ensure engine and player are running. Returns True if restarted."""
        o = self.o
        pool = o.pool()
        try:
            running = bool(o.call(ctypes.c_bool, self.engine, "isRunning"))
            playing = bool(o.call(ctypes.c_bool, self.player, "isPlaying"))
            if running and playing:
                return False
            o.call(
                ctypes.c_bool,
                self.session,
                "setActive:error:",
                (ctypes.c_bool, True),
                (ID, None),
            )
            if not o.call(ctypes.c_bool, self.engine, "isRunning"):
                if not o.call(ctypes.c_bool, self.engine, "startAndReturnError:", (ID, None)):
                    raise OSError("AVAudioEngine did not start")
            o.call(None, self.player, "play")
            return True
        finally:
            o.drain(pool)

    def close(self) -> None:
        """Idempotently stop playback and restore the prior audio session."""
        o = self.o
        pool = o.pool()
        try:
            if self.player:
                o.call(None, self.player, "stop")
            if self.engine:
                o.call(None, self.engine, "stop")
            if self.session and self.category:
                o.call(
                    ctypes.c_bool,
                    self.session,
                    "setActive:withOptions:error:",
                    (ctypes.c_bool, False),
                    (ctypes.c_ulong, NOTIFY_OTHERS),
                    (ID, None),
                )
                o.call(
                    ctypes.c_bool,
                    self.session,
                    "setCategory:withOptions:error:",
                    (ID, self.category),
                    (ctypes.c_ulong, self.options),
                    (ID, None),
                )
            for attr in ("player", "engine", "category"):
                obj = getattr(self, attr)
                if obj:
                    o.call(None, obj, "release")
                    setattr(self, attr, None)
            self.session = None
        finally:
            o.drain(pool)


class KeepAlive:
    """Manages silent-audio background keepalive with automatic route recovery."""

    def __init__(self, silence_factory=Silence, poll_interval: float = 2.0) -> None:
        self._factory = silence_factory
        self._poll = poll_interval
        self._lock = threading.Lock()
        self._stop_event: threading.Event | None = None
        self._ready_event: threading.Event | None = None
        self._thread: threading.Thread | None = None
        self._enabled = False
        self._active = False
        self._restarts = 0
        self._last_error: str | None = None

    def start(self, wait_timeout: float = 1.5) -> bool:
        """Start keepalive thread. Returns True if silent audio activated."""
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return self._active
            self._enabled = True
            self._active = False
            self._last_error = None
            stop_ev = threading.Event()
            ready_ev = threading.Event()
            self._stop_event = stop_ev
            self._ready_event = ready_ev
            t = threading.Thread(
                target=self._run,
                args=(stop_ev, ready_ev),
                daemon=True,
                name="keepalive",
            )
            self._thread = t
            t.start()
        ready_ev.wait(timeout=wait_timeout)
        with self._lock:
            return self._active

    def stop(self, timeout: float = 3.0) -> None:
        """Stop keepalive and restore audio session cleanly."""
        with self._lock:
            self._enabled = False
            stop_ev = self._stop_event
            t = self._thread
        if stop_ev is not None:
            stop_ev.set()
        if t is not None and t.is_alive():
            t.join(timeout=timeout)
        with self._lock:
            self._active = False
            if self._thread is t and (t is None or not t.is_alive()):
                self._thread = None

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "enabled": self._enabled,
                "active": self._active,
                "restarts": self._restarts,
                "error": self._last_error,
            }

    def _run(self, stop_ev: threading.Event, ready_ev: threading.Event) -> None:
        silence = None
        backoff = self._poll
        try:
            silence = self._factory()
            with self._lock:
                self._active = True
                self._last_error = None
        except UnavailableError as e:
            with self._lock:
                self._active = False
                self._last_error = str(e)
            ready_ev.set()
            logger.info("Background keepalive unavailable: %s", e)
            return
        except Exception as e:
            # Transient startup failure on iOS (e.g. phone call / Bluetooth route change):
            # report initial state promptly, then stay in the watchdog retry loop.
            with self._lock:
                self._active = False
                self._last_error = str(e)
            backoff = min(self._poll * 2, 10.0)
            logger.info("Background keepalive initial start failed, will retry: %s", e)
        ready_ev.set()

        try:
            while not stop_ev.wait(backoff):
                try:
                    if silence is None:
                        silence = self._factory()
                        with self._lock:
                            self._active = True
                            self._restarts += 1
                            self._last_error = None
                        backoff = self._poll
                    else:
                        restarted = silence.check()
                        if restarted:
                            with self._lock:
                                self._restarts += 1
                                self._active = True
                                self._last_error = None
                        backoff = self._poll
                except UnavailableError as e:
                    with self._lock:
                        self._active = False
                        self._last_error = str(e)
                    return
                except Exception as e:
                    # Audio route / sample rate change (e.g. AirPods connect/disconnect)
                    # can invalidate an existing AVAudioEngine: tear it down and rebuild.
                    if silence is not None:
                        try:
                            silence.close()
                        except Exception:
                            pass
                        silence = None
                    with self._lock:
                        self._active = False
                        self._last_error = str(e)
                    backoff = min(backoff * 2, 10.0)
                    logger.info("Background keepalive interrupted, retrying: %s", e)
        finally:
            if silence is not None:
                try:
                    silence.close()
                except Exception:
                    pass
            with self._lock:
                self._active = False


def set_screen_idle_disabled(disabled: bool) -> bool:
    """Keep the screen on (Pythonista fallback, or opt-in `--keep-screen-on`)."""
    try:
        import console
        from objc_util import on_main_thread

        on_main_thread(console.set_idle_timer_disabled)(bool(disabled))
        return True
    except ImportError:
        return False
    except Exception:
        return False
