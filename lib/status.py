#!python3
# Pretty statistics view originally by @philrosenthal.

import asyncio
import logging
import sys
import threading
import time
from typing import Any, Callable

if "Pythonista" in (sys.executable or ""):
    import console


class ThroughputTracker:
    def __init__(self, smoothing: float = 0.5):
        self._smoothing = smoothing
        self._window = 0
        self._average = 0.0
        self._total = 0
        self._last_update = time.monotonic()
        self._lock = threading.Lock()

    def add(self, amount: int) -> None:
        with self._lock:
            self._window += amount

    def update(self) -> tuple[float, int]:
        with self._lock:
            now = time.monotonic()
            duration = now - self._last_update
            if duration < 0.1:
                return (self._average, self._total + self._window)

            self._last_update = now
            new_speed = self._window / duration
            smoothing = self._smoothing ** duration
            self._average = smoothing * self._average + (1 - smoothing) * new_speed
            self._total += self._window
            self._window = 0
            return (self._average, self._total)


class TrafficStats:
    def add_inbound(self, nbytes: int) -> None:
        ...

    def add_outbound(self, nbytes: int) -> None:
        ...

    def add_connection(self) -> None:
        ...

    def remove_connection(self) -> None:
        ...


class SimpleTrafficStats(TrafficStats):
    def __init__(self) -> None:
        self.inbound = 0
        self.outbound = 0
        self.connections = 0

    def add_inbound(self, nbytes: int) -> None:
        self.inbound += nbytes

    def add_outbound(self, nbytes: int) -> None:
        self.outbound += nbytes

    def add_connection(self) -> None:
        self.connections += 1

    def remove_connection(self) -> None:
        self.connections = max(0, self.connections - 1)


class StatusMonitor(TrafficStats, logging.Handler):
    def __init__(
        self,
        banner: str | Callable[[], str] = "",
        interval: float = 1,
        smoothing: float = 0.5,
        log_level: int = logging.NOTSET,
    ):
        logging.Handler.__init__(self, log_level)
        self._banner = banner
        self.interval = interval
        self.inbound = ThroughputTracker(smoothing)
        self.outbound = ThroughputTracker(smoothing)
        self.num_connections = 0
        self.total_connections = 0
        self.messages: list[str] = []
        self.num_errors = 0
        self.started_at = time.monotonic()
        self._lock = threading.Lock()

    def set_banner(self, banner: str | Callable[[], str]) -> None:
        self._banner = banner

    def get_banner(self) -> str:
        return self._banner() if callable(self._banner) else self._banner

    def add_inbound(self, nbytes: int) -> None:
        self.inbound.add(nbytes)

    def add_outbound(self, nbytes: int) -> None:
        self.outbound.add(nbytes)

    def add_connection(self) -> None:
        with self._lock:
            self.num_connections += 1
            self.total_connections += 1

    def remove_connection(self) -> None:
        with self._lock:
            self.num_connections = max(0, self.num_connections - 1)

    def emit(self, record: logging.LogRecord) -> None:
        msg = self.format(record)
        with self._lock:
            self.messages.append(msg)
            if len(self.messages) > 20:
                self.messages = self.messages[-20:]
            if record.levelno >= logging.ERROR:
                self.num_errors += 1

    def snapshot(self) -> dict[str, Any]:
        """Thread-safe snapshot for the Web UI and status CLI."""
        in_bps, in_total = self.inbound.update()
        out_bps, out_total = self.outbound.update()
        megabit = 1024 * 1024 / 8
        with self._lock:
            conns = self.num_connections
            total_conns = self.total_connections
            errors = self.num_errors
            messages = list(self.messages[-10:])
        return {
            "in_mbps": round(in_bps / megabit, 2),
            "out_mbps": round(out_bps / megabit, 2),
            "in_bytes": in_total,
            "out_bytes": out_total,
            "total_bytes": in_total + out_total,
            "connections": conns,
            "total_connections": total_conns,
            "errors": errors,
            "messages": messages,
            "uptime_seconds": int(time.monotonic() - self.started_at),
        }

    def render_once(self) -> None:
        snap = self.snapshot()
        megabyte = 1024 * 1024

        if "Pythonista" in (sys.executable or ""):
            console.clear()
        else:
            # Home + clear screen (avoids full terminal reset flicker in a-Shell)
            print("\033[2J\033[H", end="")

        banner = self.get_banner()
        if banner:
            print(banner)

        print(f"{'Direction':<12} | {'Traffic (Mbps)':<15}")
        print(f"{'-'*12} | {'-'*15}")
        print(f"{'In':<12} | {snap['in_mbps']:<15.2f}")
        print(f"{'Out':<12} | {snap['out_mbps']:<15.2f}")
        print()
        print(f"{'Connections:':<12} {snap['connections']:>6}")
        print(f"{'Total In:':<12} {snap['in_bytes'] / megabyte:>6.2f} MB")
        print(f"{'Total Out:':<12} {snap['out_bytes'] / megabyte:>6.2f} MB")
        print(f"{'Total:':<12} {snap['total_bytes'] / megabyte:>6.2f} MB")
        print()
        if snap["errors"]:
            print(f"Errors: {snap['errors']}")
        if snap["messages"]:
            print("Recent log messages:")
            for msg in snap["messages"][-5:]:
                print(f"    {msg}")
        sys.stdout.flush()

    async def render_forever(self, stop_event: asyncio.Event | None = None) -> None:
        self.render_once()
        while True:
            if stop_event is not None:
                try:
                    await asyncio.wait_for(stop_event.wait(), timeout=self.interval)
                    return
                except asyncio.TimeoutError:
                    pass
            else:
                await asyncio.sleep(self.interval)
            self.render_once()


if __name__ == "__main__":
    import random

    stats = StatusMonitor("Test mode", interval=1)
    logging.getLogger().addHandler(stats)

    async def random_traffic() -> None:
        stats.add_connection()
        while True:
            await asyncio.sleep(0.1)
            stats.add_inbound(random.randrange(100000))
            stats.add_outbound(random.randrange(100000))
            if random.random() < 0.1:
                logging.error("random error %d", random.randrange(100))

    async def main() -> None:
        asyncio.create_task(random_traffic())
        await stats.render_forever()

    asyncio.run(main())
