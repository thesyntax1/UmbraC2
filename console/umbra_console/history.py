"""What the console has run, and what it answered.

The team server writes its own audit line for every write, and that is the
record that matters: it is on the server, it is signed, and it cannot be
edited from here.  This file is the *other* half -- what this browser asked,
in the order it asked, with the answer it got -- and it exists because the
operator needs it while working:

  * "did that land?" after a form was submitted and the tab moved on;
  * "what did I send in that batch?" when a fan-out half failed;
  * "the same three calls again" for a sweep that has to be repeated.

So it is deliberately not an audit log and it does not pretend to be one.  It
is per-process, in memory, bounded, and it dies with the console.  The
server's ledger is the one that survives.

Nothing here is written to disk: a history of every command an operator ran,
on the console host, is a file worth stealing, and the server already has the
authoritative copy behind its own access control.
"""

from __future__ import annotations

import threading
import time
from typing import Any, Dict, List, Optional

# A console session is a few hundred calls, not a million.  The bound is what
# keeps this from becoming a memory leak in a long-lived process; the oldest
# entry goes first, and the count of what was dropped is reported, so the page
# can say "and 40 more before that" instead of lying by omission.
LIMIT = 500


class History:
    """The ring buffer of what this console sent."""

    def __init__(self, limit: int = LIMIT) -> None:
        self._lock = threading.Lock()
        self._rows: List[Dict[str, Any]] = []
        self._next = 1
        self._dropped = 0
        self._limit = limit

    def add(self, entry: Dict[str, Any]) -> Dict[str, Any]:
        """Record one call and hand it back with its sequence number."""
        with self._lock:
            row = {"seq": self._next, "at": time.time(), **entry}
            self._next += 1
            self._rows.append(row)
            if len(self._rows) > self._limit:
                # drop a tenth at a time: trimming one per call would make
                # every write a list copy under the lock
                cut = max(1, self._limit // 10)
                self._dropped += cut
                del self._rows[:cut]
            return row

    def rows(self, limit: int = 100, command: str = "",
             ok: Optional[bool] = None) -> Dict[str, Any]:
        """Newest first, filtered, with the count of what fell off the end."""
        with self._lock:
            rows = list(reversed(self._rows))
            dropped = self._dropped
        if command:
            rows = [r for r in rows if r.get("command") == command]
        if ok is not None:
            rows = [r for r in rows if bool(r.get("ok")) is ok]
        return {"rows": rows[:max(1, limit)], "total": len(rows),
                "dropped": dropped}

    def get(self, seq: int) -> Optional[Dict[str, Any]]:
        with self._lock:
            for row in self._rows:
                if row.get("seq") == seq:
                    return dict(row)
        return None

    def clear(self) -> int:
        with self._lock:
            count = len(self._rows)
            self._rows.clear()
            self._dropped = 0
            return count

    def summary(self) -> Dict[str, Any]:
        """One line for the header: how many, how many failed, how fast."""
        with self._lock:
            rows = list(self._rows)
            dropped = self._dropped
        if not rows:
            return {"total": 0, "failed": 0, "ms": 0, "dropped": dropped}
        return {
            "total": len(rows) + dropped,
            "failed": sum(1 for r in rows if not r.get("ok")),
            "ms": sum(int(r.get("ms") or 0) for r in rows),
            "dropped": dropped,
            "first": rows[0]["at"],
            "last": rows[-1]["at"],
        }


HISTORY = History()
