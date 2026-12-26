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
import queue
import threading
import time
from typing import Any

logger = logging.getLogger("awake")

MIX_WITH_OTHERS = 1  # AVAudioSessionCategoryOptionMixWithOthers
NOTIFY_OTHERS = 1    # AVAudioSessionSetActiveOptionNotifyOthersOnDeactivation
LOOPS = 1            # AVAudioPlayerNodeBufferLoops
ID = ctypes.c_void_p

UI_APPLICATION_STATE_ACTIVE = 0
UI_APPLICATION_STATE_INACTIVE = 1
UI_APPLICATION_STATE_BACKGROUND = 2


class UnavailableError(OSError):
    """Permanent platform unavailability (e.g. non-iOS where AVAudioSession doesn't exist)."""


_OBJC_LIB: Any = None
_OBJC_SEND: int = 0
_OBJC_LOCK = threading.Lock()


def _load_objc_avfoundation() -> tuple[Any, int]:
    global _OBJC_LIB, _OBJC_SEND
    with _OBJC_LOCK:
        if _OBJC_LIB is not None:
            return _OBJC_LIB, _OBJC_SEND
        try:
            lib = ctypes.CDLL("/usr/lib/libobjc.A.dylib")
            ctypes.CDLL("/System/Library/Frameworks/AVFoundation.framework/AVFoundation")
        except OSError as e:
            raise UnavailableError(str(e)) from e
        lib.objc_getClass.restype = ID
        lib.objc_getClass.argtypes = [ctypes.c_char_p]
        lib.sel_registerName.restype = ID
        lib.sel_registerName.argtypes = [ctypes.c_char_p]
        lib.objc_autoreleasePoolPush.restype = ID
        lib.objc_autoreleasePoolPop.argtypes = [ID]
        send = ctypes.cast(lib.objc_msgSend, ID).value
        _OBJC_LIB = lib
        _OBJC_SEND = send
        return lib, send


class ObjC:
    """Typed objc_msgSend wrapper using ctypes, with explicit autorelease pools."""

    def __init__(self) -> None:
        self.lib, self.send = _load_objc_avfoundation()
        self._protos: dict[tuple[Any, ...], Any] = {}
        self._sels: dict[str, Any] = {}

    def cls(self, name: str) -> int:
        c = self.lib.objc_getClass(name.encode("ascii"))
        if not c:
            raise UnavailableError("Objective-C class %s not available" % name)
        return c

    def _sel(self, selector: str) -> Any:
        sel = self._sels.get(selector)
        if sel is None:
            sel = self.lib.sel_registerName(selector.encode("ascii"))
            self._sels[selector] = sel
        return sel

    def call(self, restype: Any, obj: Any, selector: str, *args: tuple[Any, Any]) -> Any:
        key = (restype,) + tuple(t for t, _ in args)
        fn = self._protos.get(key)
        if fn is None:
            fn = ctypes.CFUNCTYPE(restype, ID, ID, *(t for t, _ in args))(self.send)
            self._protos[key] = fn
        return fn(obj, self._sel(selector), *(v for _, v in args))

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
        self._starting = False
        self._restarts = 0
        self._last_error: str | None = None

    def start(self, wait_timeout: float = 1.5) -> bool:
        """Start keepalive thread. Returns True if silent audio activated.

        Pass `wait_timeout=0` to launch audio activation asynchronously without
        blocking startup on iOS AVAudioSession / AVAudioEngine IPC.
        """
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return self._active
            self._enabled = True
            self._active = False
            self._starting = True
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
        if wait_timeout > 0:
            ready_ev.wait(timeout=wait_timeout)
        with self._lock:
            return self._active

    def stop(self, timeout: float = 3.0) -> None:
        """Stop keepalive and restore audio session cleanly."""
        with self._lock:
            self._enabled = False
            self._starting = False
            stop_ev = self._stop_event
            t = self._thread
        if stop_ev is not None:
            stop_ev.set()
        if t is not None and t.is_alive():
            t.join(timeout=timeout)
        with self._lock:
            self._active = False
            self._starting = False
            if self._thread is t and (t is None or not t.is_alive()):
                self._thread = None

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "enabled": self._enabled,
                "active": self._active,
                "starting": self._starting,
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
                self._starting = False
                self._last_error = None
        except UnavailableError as e:
            with self._lock:
                self._active = False
                self._starting = False
                self._last_error = str(e)
            ready_ev.set()
            logger.info("Background keepalive unavailable: %s", e)
            return
        except Exception as e:
            # Transient startup failure on iOS (e.g. phone call / Bluetooth route change):
            # report initial state promptly, then stay in the watchdog retry loop.
            with self._lock:
                self._active = False
                self._starting = False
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


class _UIKitAppState:
    """Queries `UIApplication.sharedApplication.applicationState` on the iOS main thread.

    Uses pure Objective-C `NSInvocation` + `performSelectorOnMainThread:withObject:waitUntilDone:`
    so the main thread never re-enters Python / acquires the GIL. On non-iOS platforms
    (macOS, Linux, tests), UIKit is absent and `is_foreground()` returns `None`.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._loaded = False
        self._unavailable = False
        self._lib: Any = None
        self._send: int = 0
        self._ui_app_cls: Any = None
        self._ns_invocation_cls: Any = None
        self._app: Any = None
        self._worker: threading.Thread | None = None
        self._work_q: queue.Queue[Any] = queue.Queue(maxsize=1)
        self._wedged_done: threading.Event | None = None
        self._protos: dict[tuple[Any, ...], Any] = {}
        self._sels: dict[str, Any] = {}

    def _ensure_loaded(self) -> bool:
        if self._loaded:
            return not self._unavailable
        self._loaded = True
        try:
            lib = ctypes.CDLL("/usr/lib/libobjc.A.dylib")
            ctypes.CDLL("/System/Library/Frameworks/Foundation.framework/Foundation")
            ctypes.CDLL("/System/Library/Frameworks/UIKit.framework/UIKit")
            lib.objc_getClass.restype = ID
            lib.objc_getClass.argtypes = [ctypes.c_char_p]
            lib.sel_registerName.restype = ID
            lib.sel_registerName.argtypes = [ctypes.c_char_p]
            lib.objc_autoreleasePoolPush.restype = ID
            lib.objc_autoreleasePoolPop.argtypes = [ID]
            ui_app_cls = lib.objc_getClass(b"UIApplication")
            ns_inv_cls = lib.objc_getClass(b"NSInvocation")
            if not ui_app_cls or not ns_inv_cls:
                self._unavailable = True
                return False
            self._lib = lib
            self._send = ctypes.cast(lib.objc_msgSend, ID).value
            self._ui_app_cls = ui_app_cls
            self._ns_invocation_cls = ns_inv_cls
            return True
        except OSError:
            self._unavailable = True
            return False

    def _sel(self, name: str) -> Any:
        sel = self._sels.get(name)
        if sel is None:
            sel = self._lib.sel_registerName(name.encode("ascii"))
            self._sels[name] = sel
        return sel

    def _call(self, restype: Any, obj: Any, selector: str, *args: tuple[Any, Any]) -> Any:
        key = (restype,) + tuple(t for t, _ in args)
        fn = self._protos.get(key)
        if fn is None:
            fn = ctypes.CFUNCTYPE(restype, ID, ID, *(t for t, _ in args))(self._send)
            self._protos[key] = fn
        return fn(obj, self._sel(selector), *(v for _, v in args))

    def _ensure_worker(self) -> None:
        if self._worker is not None and self._worker.is_alive():
            return

        def _worker_loop() -> None:
            while True:
                inv, ret_type, done, state_lock, result_box, timed_out_box = self._work_q.get()
                p = self._lib.objc_autoreleasePoolPush()
                try:
                    self._call(
                        None,
                        inv,
                        "performSelectorOnMainThread:withObject:waitUntilDone:",
                        (ID, self._sel("invoke")),
                        (ID, None),
                        (ctypes.c_bool, True),
                    )
                    buf = ret_type()
                    self._call(None, inv, "getReturnValue:", (ID, ctypes.addressof(buf)))
                    with state_lock:
                        if not timed_out_box[0]:
                            result_box.append(buf.value)
                except Exception:
                    pass
                finally:
                    try:
                        self._call(None, inv, "release")
                    except Exception:
                        pass
                    self._lib.objc_autoreleasePoolPop(p)
                    done.set()

        t = threading.Thread(target=_worker_loop, daemon=True, name="uikit-state")
        t.start()
        self._worker = t

    def _on_main(self, target: Any, selector: str, ret_type: Any, timeout: float = 2.0) -> tuple[bool, Any]:
        if self._wedged_done is not None:
            if not self._wedged_done.is_set():
                return False, None
            self._wedged_done = None

        pool = self._lib.objc_autoreleasePoolPush()
        try:
            sel = self._sel(selector)
            sig = self._call(ID, target, "methodSignatureForSelector:", (ID, sel))
            if not sig:
                return False, None
            inv = self._call(ID, self._ns_invocation_cls, "invocationWithMethodSignature:", (ID, sig))
            if not inv:
                return False, None
            self._call(None, inv, "setTarget:", (ID, target))
            self._call(None, inv, "setSelector:", (ID, sel))
            self._call(None, inv, "retainArguments")
            self._call(ID, inv, "retain")
        finally:
            self._lib.objc_autoreleasePoolPop(pool)

        done = threading.Event()
        state_lock = threading.Lock()
        result_box: list[Any] = []
        timed_out_box = [False]

        self._ensure_worker()
        self._work_q.put((inv, ret_type, done, state_lock, result_box, timed_out_box))
        if not done.wait(timeout):
            with state_lock:
                if not done.is_set():
                    timed_out_box[0] = True
                    self._wedged_done = done
                    return False, None
        if not result_box:
            return False, None
        return True, result_box[0]

    def app_state(self, timeout: float = 2.0) -> int | None:
        """Return UIApplicationState (0=Active, 1=Inactive, 2=Background), or None."""
        with self._lock:
            if not self._ensure_loaded():
                return None
            if not self._app:
                ok, app = self._on_main(self._ui_app_cls, "sharedApplication", ID, timeout=timeout)
                if not ok or not app:
                    return None
                self._app = app
            ok, val = self._on_main(self._app, "applicationState", ctypes.c_long, timeout=timeout)
            if not ok or val is None:
                return None
            return int(val)

    def is_foreground(self, timeout: float = 2.0) -> bool | None:
        """Return True if iOS app is foreground-active, False if background/inactive/unresponsive,
        or None on non-iOS platforms where UIKit is unavailable."""
        with self._lock:
            if not self._ensure_loaded():
                return None
        state = self.app_state(timeout=timeout)
        if state is None:
            return False
        return state == UI_APPLICATION_STATE_ACTIVE


_app_state_probe = _UIKitAppState()


def app_state(timeout: float = 2.0) -> int | None:
    """Return iOS UIApplicationState (0=Active, 1=Inactive, 2=Background), or None."""
    return _app_state_probe.app_state(timeout=timeout)


def is_foreground(timeout: float = 2.0) -> bool | None:
    """Return True if app is foreground-active on iOS, False if not, or None off iOS."""
    return _app_state_probe.is_foreground(timeout=timeout)
