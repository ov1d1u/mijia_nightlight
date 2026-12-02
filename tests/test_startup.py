"""Exercise discovery scheduling without Home Assistant or Bluetooth hardware."""

import asyncio
import importlib.util
from pathlib import Path
import sys
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock, patch


class DiscoverySchedulingTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tasks = []
        self.instance = SimpleNamespace(connect_if_needed=AsyncMock())
        names = (
            "homeassistant",
            "homeassistant.config_entries",
            "homeassistant.const",
            "homeassistant.core",
            "homeassistant.components",
            "homeassistant.components.bluetooth",
            "homeassistant.components.bluetooth.match",
            "_nightlight_startup_test.mjyd2s",
            "_nightlight_startup_test.const",
        )
        modules = {name: ModuleType(name) for name in names}
        modules["homeassistant.config_entries"].ConfigEntry = object
        modules["homeassistant.const"].Platform = SimpleNamespace(
            SWITCH="switch",
            NUMBER="number",
            BINARY_SENSOR="binary_sensor",
            SELECT="select",
            SENSOR="sensor",
        )
        modules["homeassistant.const"].CONF_MAC = "mac"
        modules["homeassistant.core"].HomeAssistant = object
        modules["homeassistant.core"].callback = lambda func: func
        self.bluetooth = modules["homeassistant.components.bluetooth"]
        self.bluetooth.BluetoothScanningMode = SimpleNamespace(PASSIVE="passive")
        self.bluetooth.async_register_callback = Mock(return_value=Mock())
        modules["homeassistant.components.bluetooth.match"].ADDRESS = "address"
        modules[
            "homeassistant.components.bluetooth.match"
        ].BluetoothCallbackMatcher = dict
        modules["_nightlight_startup_test.mjyd2s"].MJYD2S = Mock(
            return_value=self.instance
        )
        modules["_nightlight_startup_test.const"].DOMAIN = "mijia_nightlight"
        modules["_nightlight_startup_test.const"].CONF_MI_TOKEN = "mi_token"

        path = (
            Path(__file__).resolve().parents[1]
            / "custom_components/mijia_nightlight/__init__.py"
        )
        spec = importlib.util.spec_from_file_location("_nightlight_startup_test", path)
        self.integration = importlib.util.module_from_spec(spec)
        modules[spec.name] = self.integration
        with patch.dict(sys.modules, modules):
            spec.loader.exec_module(self.integration)

        self.hass = SimpleNamespace(
            data={},
            async_create_task=Mock(),
            config_entries=SimpleNamespace(async_forward_entry_setups=AsyncMock()),
        )
        self.entry = SimpleNamespace(
            entry_id="nightlight",
            data={"mac": "AA:BB:CC:DD:EE:FF"},
            options={},
            async_on_unload=Mock(),
            add_update_listener=Mock(),
            async_create_background_task=Mock(side_effect=self.create_background_task),
        )
        self.assertTrue(await self.integration.async_setup_entry(self.hass, self.entry))
        self.discovered = self.bluetooth.async_register_callback.call_args.args[1]

    def create_background_task(self, hass, coro, name, *, eager_start):
        task = asyncio.create_task(coro, name=name)
        self.tasks.append(task)
        return task

    def advertise(self):
        self.discovered(SimpleNamespace(address="AA:BB:CC:DD:EE:FF"), None)

    async def asyncTearDown(self):
        for task in self.tasks:
            task.cancel()
        await asyncio.gather(*self.tasks, return_exceptions=True)

    async def test_slow_connection_uses_entry_background_task(self):
        gate = asyncio.Event()
        self.instance.connect_if_needed.side_effect = gate.wait
        self.advertise()
        await asyncio.sleep(0)
        self.assertFalse(self.tasks[0].done())
        self.hass.async_create_task.assert_not_called()
        self.entry.async_create_background_task.assert_called_once()
        self.assertIn("AA:BB:CC:DD:EE:FF", self.tasks[0].get_name())

    async def test_advertisements_coalesce_before_and_during_connection(self):
        gate = asyncio.Event()
        self.instance.connect_if_needed.side_effect = gate.wait
        for _ in range(10):
            self.advertise()
        await asyncio.sleep(0)
        for _ in range(10):
            self.advertise()
        self.assertEqual(len(self.tasks), 1)
        self.instance.connect_if_needed.assert_awaited_once()

    async def test_next_advertisement_can_retry_after_completion(self):
        self.advertise()
        await self.tasks[0]
        self.advertise()
        await self.tasks[1]
        self.assertEqual(self.instance.connect_if_needed.await_count, 2)

    async def test_next_advertisement_can_retry_after_failure(self):
        self.instance.connect_if_needed.side_effect = [RuntimeError("BLE failed"), None]
        self.advertise()
        with self.assertRaisesRegex(RuntimeError, "BLE failed"):
            await self.tasks[0]
        self.advertise()
        await self.tasks[1]
        self.assertEqual(self.instance.connect_if_needed.await_count, 2)


if __name__ == "__main__":
    unittest.main()
