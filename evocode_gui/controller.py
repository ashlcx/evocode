"""Single-worker execution; vehicle writes cannot be cancelled halfway through."""
from __future__ import annotations

import queue
import threading
from typing import Callable


class BusyError(RuntimeError):
    pass


class Controller:
    def __init__(self):
        self.events = queue.Queue()
        self._thread = None

    @property
    def busy(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def submit(self, label: str, function: Callable) -> None:
        if self.busy:
            raise BusyError("another operation is still running")
        self.events.put(("started", label, None))

        def run():
            try:
                result = function()
            except Exception as e:
                self.events.put(("error", label, e))
            else:
                self.events.put(("done", label, result))

        # Non-daemon + a guarded close prevents process exit during a flash.
        self._thread = threading.Thread(target=run, name="evocode-gui", daemon=False)
        self._thread.start()

    def drain(self):
        while True:
            try:
                yield self.events.get_nowait()
            except queue.Empty:
                return
