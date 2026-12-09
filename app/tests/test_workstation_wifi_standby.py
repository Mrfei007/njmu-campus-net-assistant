from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, call, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT.parent / "campus-net-assistant" / "vendor"))

from campus_net_assistant import controller, wlan
from campus_net_assistant.config import AppConfig
from campus_net_assistant.ethernet import LinkedEthernetInfo
from campus_net_assistant.wlan import WlanInfo


HOTSPOT = WlanInfo("Wi-Fi 2", "Phone", "192.0.2.10")
CABLE = LinkedEthernetInfo("Ethernet", "Physical LAN", 7)
NO_LINK = "physical-ethernet-link-not-found"
STANDBY = "workstation-wifi-online"


class StopMonitor(Exception):
    """Stop the real monitor loop at a mocked wait boundary."""


class ConnectedWlanTests(unittest.TestCase):
    def test_reads_associated_adapters_by_name_and_skips_vanished_interfaces(self):
        interfaces = [("Disconnected", ""), ("Vanished", "Guest"),
                      (HOTSPOT.interface, HOTSPOT.ssid)]
        with (patch.object(wlan, "_netsh_interfaces", return_value=interfaces),
              patch.object(wlan, "get_wlan", side_effect=[None, HOTSPOT]) as get_wlan):
            self.assertEqual(list(wlan.connected_wlans()), [HOTSPOT])
        self.assertEqual(get_wlan.call_args_list, [call("Vanished"), call(HOTSPOT.interface)])


class StandbyFixture(unittest.TestCase):
    def mock_controller(self, name, **kwargs):
        return self.enterContext(patch.object(controller, name, autospec=True, **kwargs))

    def setUp(self):
        self.config = AppConfig(connection_mode="workstation_ruijie")
        # A configured (non-default) campus SSID must also be excluded.
        self.config.portal.ssid = "Test Campus"
        self.link = self.mock_controller("detect_linked_physical_ethernet",
                                         side_effect=RuntimeError(NO_LINK))
        self.wlans = self.mock_controller("connected_wlans", side_effect=lambda: iter([HOTSPOT]))
        self.probe = self.mock_controller("_connectivity_online", return_value=True)


class WorkstationWifiPredicateTests(StandbyFixture):
    def test_other_modes_do_not_inspect_adapters(self):
        for mode in ("wireless", "dorm_ethernet"):
            with self.subTest(mode=mode):
                self.config.connection_mode = mode
                self.assertIs(controller._workstation_wifi_online(self.config), False)
        self.link.assert_not_called()
        self.wlans.assert_not_called()
        self.probe.assert_not_called()

    def test_link_present_or_unknown_does_not_consult_wifi(self):
        for error in (None, RuntimeError("ambiguous-physical-ethernet-links"),
                      RuntimeError(NO_LINK + "-unexpected"), OSError(NO_LINK)):
            with self.subTest(error=error):
                self.link.side_effect = error
                self.link.return_value = CABLE
                self.assertIs(controller._workstation_wifi_online(self.config), False)
        self.wlans.assert_not_called()
        self.probe.assert_not_called()

    def test_no_eligible_wlan_does_not_probe_default_route(self):
        adapters = [WlanInfo("Wi-Fi", "", HOTSPOT.ip), WlanInfo("Wi-Fi", "Phone", ""),
                    WlanInfo("Wi-Fi", self.config.portal.ssid, HOTSPOT.ip)]
        for wlans in ([], adapters):
            with self.subTest(wlans=wlans):
                self.wlans.side_effect = lambda: iter(wlans)
                self.assertIs(controller._workstation_wifi_online(self.config), False)
        self.probe.assert_not_called()

    def test_wifi_is_not_online_until_its_bound_probe_succeeds(self):
        self.probe.return_value = False
        self.assertIs(controller._workstation_wifi_online(self.config), False)
        self.probe.assert_called_once_with(self.config, HOTSPOT.ip)

    def test_skip_campus_and_try_multiple_wifi_interfaces(self):
        campus = WlanInfo("Wi-Fi", self.config.portal.ssid, "192.0.2.8")
        offline = WlanInfo("USB Wi-Fi", "Offline", "192.0.2.9")
        unused = WlanInfo("Wi-Fi 3", "Spare", "192.0.2.11")
        self.wlans.side_effect = lambda: iter([campus, offline, HOTSPOT, unused])
        self.probe.side_effect = [False, True]
        self.assertIs(controller._workstation_wifi_online(self.config), True)
        self.link.assert_called_once_with()
        self.assertEqual(self.probe.call_args_list,
                         [call(self.config, offline.ip), call(self.config, HOTSPOT.ip)])


class WorkstationWifiMonitorTests(StandbyFixture):
    def setUp(self):
        super().setUp()
        self.state = {"armed": True, "policy": "active", "source": "configuration"}
        self.awake = Mock(spec=controller.SystemAwakeLease)
        for name in ("prune", "event", "append_connectivity_event", "save_monitor_state", "_ensure_uu"):
            self.mock_controller(name)
        self.baseline = self.mock_controller("save_morning_online_baseline")
        self.mock_controller("read_status", return_value={})
        self.mock_controller("load_config", return_value=self.config)
        self.mock_controller("load_monitor_state", return_value=self.state)
        self.mock_controller("suppression_remaining_seconds", return_value=0)
        self.mock_controller("_in_monitor_window", return_value=True)
        self.wake = self.mock_controller("open_wake_request", return_value=None)
        self.mock_controller("create_fallback_request_if_due", return_value=None)
        self.status = self.mock_controller("write_status")
        self.prepare = self.mock_controller("prepare_workstation_startup", return_value=True)
        self.passive = self.mock_controller("_online_detail", return_value=(False, "test-offline"))
        self.active = self.mock_controller("_monitor_probe", return_value=(True, "test-wired", 1))
        self.arm = self.mock_controller("arm_monitor", return_value=self.state)
        self.recover = self.mock_controller("_recover", return_value=False)
        self.watchdog = self.mock_controller("_maybe_restart_keepalive")
        self.wait = self.mock_controller("wait_for_monitor_signal", side_effect=StopMonitor)
        self.normal_wait = self.mock_controller("_wait_for_next_probe", side_effect=StopMonitor)

    def run_until_wait(self):
        with self.assertRaises(StopMonitor):
            controller._monitor_locked(self.config, once=False, awake=self.awake)

    def assert_standby(self):
        self.assertEqual(self.status.call_args.args[:2], (STANDBY, True))
        for operation in (self.prepare, self.passive, self.arm, self.active,
                          self.recover, self.watchdog, self.normal_wait):
            operation.assert_not_called()

    def test_once_reports_wifi_online_without_arming_or_waiting(self):
        controller._monitor_locked(self.config, once=True, awake=self.awake)
        self.assert_standby()
        self.wait.assert_not_called()

    def test_active_standby_waits_five_minutes_without_startup_or_wired_probe(self):
        self.assertEqual(controller.WORKSTATION_WIFI_STANDBY_SECONDS, 300)
        self.run_until_wait()
        self.assert_standby()
        self.wait.assert_called_once_with(300)

    def test_passive_standby_does_not_arm_from_external_wifi(self):
        self.state.update(armed=False, policy="passive")
        self.run_until_wait()
        self.assert_standby()
        self.assertFalse(self.state["armed"])
        self.wait.assert_called_once_with(300)

    def test_reconnected_cable_resumes_active_monitor_without_a_wifi_probe(self):
        self.link.side_effect = [RuntimeError(NO_LINK), CABLE]

        def standby_timeout(seconds):
            self.assertEqual(seconds, 300)
            self.assert_standby()
            return False

        self.wait.side_effect = standby_timeout
        self.run_until_wait()
        self.wait.assert_called_once_with(300)
        self.probe.assert_called_once_with(self.config, HOTSPOT.ip)
        self.prepare.assert_called_once()
        self.active.assert_called_once()
        self.normal_wait.assert_called_once_with(self.config.monitor_interval_seconds)

    def test_lost_wifi_returns_to_passive_monitor_without_arming(self):
        self.state.update(armed=False, policy="passive")
        self.probe.side_effect = [True, False]
        self.wait.side_effect = [False, StopMonitor()]
        self.run_until_wait()
        self.assertEqual(self.wait.call_args_list,
                         [call(300), call(self.config.passive_probe_interval_seconds)])
        self.prepare.assert_called_once()
        self.passive.assert_called_once_with(self.config)
        self.arm.assert_not_called()
        self.active.assert_not_called()
        self.recover.assert_not_called()

    def test_wake_signal_during_standby_completes_without_wired_auth(self):
        self.config.wake_enabled = True
        self.state["wake_keep_awake"] = True
        self.wake.side_effect = [None, {"id": "wake-1", "source": "wake-task"}]
        self.wait.side_effect = [True, StopMonitor()]
        self.mock_controller("mark_wake_request_running", return_value=True)
        complete = self.mock_controller("complete_wake_request")
        self.run_until_wait()
        complete.assert_called_once()
        self.assertEqual(complete.call_args.args[:2], ("wake-1", True))
        self.baseline.assert_not_called()  # Wi-Fi is not proof of campus authentication.
        self.assert_standby()
        self.assertEqual(self.wait.call_args_list, [call(300), call(300)])


if __name__ == "__main__":
    unittest.main()
