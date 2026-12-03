# Copyright (c) 2026, WSO2 LLC. (https://www.wso2.com/) All Rights Reserved.

# WSO2 LLC. licenses this file to you under the Apache License,
# Version 2.0 (the "License"); you may not use this file except
# in compliance with the License.
# You may obtain a copy of the License at

# http://www.apache.org/licenses/LICENSE-2.0

# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied. See the License for the
# specific language governing permissions and limitations
# under the License.

"""A small in-memory key-value store with expiry.

Lifetimes use the monotonic clock, so a system clock correction neither cuts an
entry short nor keeps it past its time-to-live.

Used behind the agent session map (fhir_mcp_server.agent_sessions).
Everything is lost on restart, and replicas do not share it.
"""

import heapq
import time

from typing import Any, Dict, List, Tuple


class StoreFullError(RuntimeError):
    """The store holds `max_items` live entries and cannot take a new key."""


class MemoryStore:
    """Expired entries are dropped in expiry order from a heap, so each put costs
    O(log n) plus the entries that have actually expired, not a scan of the store.
    With `max_items`, a put of a new key is refused once that many entries are live."""

    def __init__(self, max_items: int | None = None) -> None:
        self._items: Dict[str, Tuple[float, Any]] = {}
        self._expiries: List[Tuple[float, str]] = []  # (expires_at, key), may hold stale pairs
        self._max_items = max_items

    def put(self, key: str, value: Any, ttl_seconds: float) -> None:
        self._purge()
        if self._max_items is not None and key not in self._items and len(self._items) >= self._max_items:
            raise StoreFullError(f"the store already holds {self._max_items} entries")
        expires_at = time.monotonic() + ttl_seconds
        self._items[key] = (expires_at, value)
        heapq.heappush(self._expiries, (expires_at, key))
        if len(self._expiries) > 2 * len(self._items) + 64:
            self._compact()  # replaced and deleted keys left stale pairs behind

    def get(self, key: str) -> Any | None:
        item = self._items.get(key)
        if item is None:
            return None
        expires_at, value = item
        if expires_at <= time.monotonic():
            self._items.pop(key, None)
            return None
        return value

    def pop(self, key: str) -> Any | None:
        """Return the value and remove it, so single-use entries cannot be replayed."""
        value = self.get(key)
        self._items.pop(key, None)
        return value

    def delete(self, key: str) -> None:
        self._items.pop(key, None)

    def __len__(self) -> int:
        """The number of live entries: expired ones are dropped first, so they never
        count towards `max_items`."""
        self._purge()
        return len(self._items)

    def _purge(self) -> None:
        now = time.monotonic()
        while self._expiries and self._expiries[0][0] <= now:
            expires_at, key = heapq.heappop(self._expiries)
            item = self._items.get(key)
            if item is not None and item[0] == expires_at:  # not replaced since
                del self._items[key]

    def _compact(self) -> None:
        self._expiries = [(expires_at, key) for key, (expires_at, _) in self._items.items()]
        heapq.heapify(self._expiries)
