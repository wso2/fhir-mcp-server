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

from types import SimpleNamespace
from unittest.mock import patch

import pytest

from fhir_mcp_server import memory_store as memory_store_module
from fhir_mcp_server.memory_store import MemoryStore, StoreFullError


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def clock():
    c = Clock()
    with patch.object(memory_store_module, "time", SimpleNamespace(monotonic=c)):
        yield c


def test_expired_entries_are_dropped_on_put(clock):
    store = MemoryStore()
    store.put("a", 1, 10)
    store.put("b", 2, 100)
    clock.now += 50
    store.put("c", 3, 10)
    assert len(store) == 2 and store.get("a") is None and store.get("b") == 2


def test_replacing_a_key_keeps_its_new_expiry(clock):
    store = MemoryStore()
    store.put("a", 1, 10)
    store.put("a", 2, 100)  # the old expiry is still in the heap
    clock.now += 50
    store.put("b", 3, 10)
    assert store.get("a") == 2


def test_full_store_refuses_new_keys_but_accepts_replacements(clock):
    store = MemoryStore(max_items=2)
    store.put("a", 1, 10)
    store.put("b", 2, 10)
    with pytest.raises(StoreFullError):
        store.put("c", 3, 10)
    store.put("a", 4, 10)
    assert store.get("a") == 4


def test_full_store_accepts_new_keys_once_entries_expire(clock):
    store = MemoryStore(max_items=1)
    store.put("a", 1, 10)
    clock.now += 11
    store.put("b", 2, 10)
    assert store.get("b") == 2 and len(store) == 1


def test_stale_heap_entries_are_compacted(clock):
    store = MemoryStore()
    for i in range(1000):
        store.put("same", i, 1000)  # each replacement leaves a stale heap pair
    assert len(store._expiries) <= 2 * len(store) + 64 + 1
    assert store.get("same") == 999


def test_len_counts_only_live_entries(clock):
    # Expired entries must not keep a capped store "full".
    store = MemoryStore(max_items=2)
    store.put("a", 1, 10)
    store.put("b", 2, 10)
    clock.now += 11
    assert len(store) == 0
