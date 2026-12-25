"""离线行程切分回归测试。使用内存 SQLite 和合成车况。"""

import unittest

from db import TrackerDatabase
from leap_client import DRIVING_GEARS, TelemetrySample, parse_telemetry
from poller import TripSegmentProcessor


class ParkLockTest(unittest.TestCase):
    base = 1_700_000_000_000

    def setUp(self):
        self.db = TrackerDatabase("sqlite:///:memory:", "test-only")
        self.addCleanup(self.db.close)
        self.db.init_schema()
        self.processor = TripSegmentProcessor(self.db)
        self.trip_id = self.feed(0, gear="3", speed=10, locked=True)["trip_id"]

    def feed(self, second, *, gear="2", speed=0, locked=False, sts=None, power=4, charge=0):
        sample = TelemetrySample(
            vin="TEST", ts_ms=self.base + (second if sts is None else sts) * 1000,
            received_at_ms=self.base + second * 1000, lat=None, lon=None,
            coord_system="GCJ02", speed_kmh=speed, mileage_km=100.0, soc=80.0,
            gear=gear, vehicle_state=power, locked=locked, charge_state=charge,
            is_driving=gear in DRIVING_GEARS or (speed or 0) > 0,
        )
        return self.processor.process_sample(sample)

    def confirm_lock(self):
        self.feed(15)
        self.feed(45, locked=True)
        self.feed(75, locked=True)

    def test_sleep_after_two_lock_samples_keeps_arrival_time(self):
        self.confirm_lock()
        self.assertEqual(self.feed(134, locked=True, sts=75)["action"], "park_cooldown")
        result = self.feed(135, locked=True, sts=75)
        self.assertEqual(result["action"], "trip_completed")
        self.assertEqual(result["reason_code"], "FINISH_LOCK_90S")
        self.assertEqual(self.db.get_trip_by_id(self.trip_id)["end_time_ms"], self.base + 15_000)
        self.assertIsNone(self.db.get_active_trip("TEST"))

    def test_already_locked_in_neutral_waits_for_original_timeout(self):
        self.feed(15, locked=True)
        self.feed(45, locked=True)
        self.assertEqual(self.feed(135, locked=True)["action"], "park_cooldown")
        self.assertEqual(self.feed(1815, locked=True)["reason_code"], "FINISH_TIMEOUT_30M")

    def test_duplicate_does_not_confirm_lock(self):
        self.feed(15)
        self.feed(45, locked=True)
        self.feed(75, locked=True, sts=45)
        self.assertEqual(self.feed(135, locked=True, sts=45)["action"], "park_cooldown")

    def test_grace_survives_clean_restart(self):
        self.confirm_lock()
        self.processor.flush_runtime_watches()
        self.processor = TripSegmentProcessor(self.db)
        self.assertEqual(self.feed(135, locked=True, sts=75)["reason_code"], "FINISH_LOCK_90S")
        self.assertEqual(self.db.get_trip_by_id(self.trip_id)["end_time_ms"], self.base + 15_000)

    def test_local_fallback_time_cannot_confirm_lock(self):
        self.feed(15)
        self.feed(45, locked=True)
        for second, sts in [(75, None), (105, "invalid"), (135, self.base + 300_000)]:
            received = self.base + second * 1000
            sample = parse_telemetry(
                {"signalMap": {"1010": "2", "1298": 1, "1319": 0, "sts": sts}},
                "TEST", received_at_ms=received,
            )
            self.assertEqual(sample.ts_ms, received)
            self.assertFalse(sample.has_vehicle_timestamp)
            self.assertEqual(self.processor.process_sample(sample)["action"], "park_cooldown")

    def test_parsed_lock_transition(self):
        for second, locked in [(15, 0), (45, 1), (75, 1), (135, 1)]:
            ts = self.base + second * 1000
            sample = parse_telemetry(
                {"signalMap": {"1010": "2", "1298": locked, "1319": 0, "1944": 4, "sts": ts}},
                "TEST", received_at_ms=ts,
            )
            result = self.processor.process_sample(sample)
        self.assertEqual(result["reason_code"], "FINISH_LOCK_90S")

    def test_stale_second_lock_sample_is_ignored(self):
        self.feed(15)
        self.feed(45, locked=True)
        self.assertEqual(self.feed(135, locked=True, sts=60)["action"], "park_cooldown")

    def test_missing_lock_or_speed_cancels_grace(self):
        for start, speed, lock in [(0, None, True), (300, 0, None)]:
            self.feed(start + 15)
            self.feed(start + 45, locked=True)
            self.feed(start + 75, locked=True)
            self.feed(start + 105, speed=speed, locked=lock)
            self.assertEqual(self.feed(start + 135, locked=True)["action"], "park_cooldown")

    def test_resume_in_drive_or_reverse_cancels_grace(self):
        for start, gear in [(0, "3"), (300, "1")]:
            self.feed(start + 15)
            self.feed(start + 45, locked=True)
            self.feed(start + 75, locked=True)
            self.feed(start + 105, gear=gear, locked=True)
            self.feed(start + 135, locked=True)
            self.assertEqual(self.feed(start + 240, locked=True)["action"], "park_cooldown")
            self.assertEqual(self.db.get_active_trip("TEST")["id"], self.trip_id)

    def test_unlock_restarts_grace(self):
        self.confirm_lock()
        self.feed(105)
        self.feed(135, locked=True)
        self.assertEqual(self.feed(165, locked=True)["action"], "park_cooldown")
        self.assertEqual(self.feed(225, locked=True)["reason_code"], "FINISH_LOCK_90S")

    def test_charging_finishes_immediately(self):
        self.confirm_lock()
        self.assertEqual(self.feed(100, locked=True, charge=1)["reason_code"], "FINISH_CHARGING")

    def test_power_off_in_park_finishes_immediately(self):
        self.confirm_lock()
        result = self.feed(100, gear="P", power=0, locked=True)
        self.assertEqual(result["reason_code"], "FINISH_POWER_OFF")
