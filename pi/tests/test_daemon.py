#!/usr/bin/env python3
"""Daemon logic with the disk, power and serial calls stubbed. Runs on any machine."""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "link"))
import esp_link
import proto

PAIR = bytes(range(0, 32))


class DaemonTest(unittest.TestCase):
    def setUp(self):
        esp_link.config = {"pair_key_hex": PAIR.hex(), "mapper": "test", "mountpoint": "/nonexistent"}
        esp_link._locked = False
        esp_link._state.update(stage="OK", fault=None, disk_open=True)
        self.sent = []
        self.calls = []
        for name, stub in {
            "serial_write": self.sent.append,
            "lock_sequence": lambda abrupt=True: self.calls.append(("lock", abrupt)),
            "_do_poweroff": lambda reason: self.calls.append(("poweroff", reason)),
        }.items():
            patcher = mock.patch.object(esp_link, name, stub)
            patcher.start()
            self.addCleanup(patcher.stop)

    def bodies(self):
        return [proto.parse_frame(PAIR, f) for f in self.sent]

    def test_tamper_locks_then_replies_and_powers_off(self):
        esp_link.handle_halt("TAMPER", "aa")
        self.assertEqual(self.calls, [("lock", True), ("poweroff", "TAMPER")])
        self.assertEqual(self.bodies(), ["HALTED:aa"])
        self.assertTrue(esp_link._is_locked())

    def test_second_halt_replies_without_locking_again(self):
        esp_link.handle_halt("QUAR", "aa")
        esp_link.handle_halt("TAMPER", "bb")
        self.assertEqual(self.calls, [("lock", True), ("poweroff", "TAMPER")])
        self.assertEqual(self.bodies(), ["HALTED:aa", "HALTED:bb"])

    def test_second_halt_waits_for_the_volume_to_close(self):
        esp_link._set_locked()
        states = iter([False, False, False, True])
        seen = []

        def closed():
            seen.append(len(self.sent))
            return next(states)

        with mock.patch.object(esp_link, "_volume_closed", closed):
            esp_link.handle_halt("QUAR", "cc")
        self.assertEqual(seen, [0, 0, 0, 0])
        self.assertEqual(self.bodies(), ["HALTED:cc"])

    def test_software_alarm_alerts_once_and_keeps_pi_on(self):
        esp_link.handle_lockdown("USB")
        esp_link.handle_lockdown("NET")
        self.assertEqual(self.calls, [("lock", True)])
        self.assertEqual([b.split(":")[2] for b in self.bodies()], ["USB"] * 3)

    def test_no_unlock_or_app_start_once_locked(self):
        esp_link._set_locked()
        self.assertFalse(esp_link.do_unlock())
        self.assertFalse(esp_link.start_app())
        self.assertEqual(self.sent, [])

    def test_guard_telemetry_is_parsed(self):
        esp_link._handle_frame("STAT:ab:7:ONLINE:012:11:A:121:79:85:1:1:0:NONE:42:v3.3.1", proto.NonceCache())
        s = esp_link._esp_status
        self.assertEqual((s["state"], s["sensors"], s["vac"], s["vbat"], s["fw_version"]),
                         ("ONLINE", "012", 12.1, 7.9, "v3.3.1"))


if __name__ == "__main__":
    unittest.main()
