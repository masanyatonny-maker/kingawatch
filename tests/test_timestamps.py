import unittest
from datetime import datetime, timezone

from kingawatch.timestamps import parse_timestamp


class TestTimestamps(unittest.TestCase):

    def test_naive_timestamp_defaults_to_utc(self):
        result = parse_timestamp("2026-12-28T12:00:00")

        self.assertEqual(result.tzinfo, timezone.utc)

    def test_zulu_timestamp(self):
        result = parse_timestamp("2026-12-28T12:00:00Z")

        self.assertEqual(result.hour, 12)

    def test_timezone_offset_converts_to_utc(self):
        result = parse_timestamp("2026-12-28T15:00:00+03:00")

        self.assertEqual(result.hour, 12)

    def test_datetime_object(self):
        value = datetime(2026, 12, 28, 12, 0)

        result = parse_timestamp(value)

        self.assertEqual(result.tzinfo, timezone.utc)

    def test_mixed_timestamps_are_comparable(self):
        timestamps = [
            parse_timestamp("2026-12-28T12:00:00"),
            parse_timestamp("2026-12-28T15:01:00+03:00"),
            parse_timestamp("2026-12-28T12:02:00Z"),
        ]

        self.assertEqual(sorted(timestamps), timestamps)


if __name__ == "__main__":
    unittest.main()
