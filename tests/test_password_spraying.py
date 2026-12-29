import unittest

from kingawatch.detector import detect_password_spraying


class TestPasswordSpraying(unittest.TestCase):

    def make_event(
        self,
        minute,
        username,
        source_ip="192.168.1.50",
        event_type="failed_login"
    ):
        return {
            "timestamp": f"2026-11-11T10:{minute:02d}:00+00:00",
            "source_ip": source_ip,
            "username": username,
            "event_type": event_type
        }

    def test_five_distinct_usernames_trigger_alert(self):
        events = [
            self.make_event(minute, username)
            for minute, username in enumerate(
                ["admin", "root", "guest", "tonny", "ubuntu"]
            )
        ]

        alerts = detect_password_spraying(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["distinct_usernames"], 5)
        self.assertEqual(alerts[0]["failed_attempts"], 5)
        self.assertEqual(
            alerts[0]["alert_type"],
            "possible_password_spraying"
        )

    def test_repeated_username_does_not_trigger_alert(self):
        events = [
            self.make_event(minute, "admin")
            for minute in range(5)
        ]

        alerts = detect_password_spraying(events)

        self.assertEqual(alerts, [])

    def test_attempts_outside_window_do_not_trigger_alert(self):
        events = [
            self.make_event(minute, username)
            for minute, username in enumerate(
                ["admin", "root", "guest", "tonny", "ubuntu"]
            )
        ]

        alerts = detect_password_spraying(
            events,
            window_minutes=3
        )

        self.assertEqual(alerts, [])

    def test_source_ips_are_evaluated_independently(self):
        events = [
            self.make_event(
                minute,
                username,
                source_ip=f"192.168.1.{minute + 1}"
            )
            for minute, username in enumerate(
                ["admin", "root", "guest", "tonny", "ubuntu"]
            )
        ]

        alerts = detect_password_spraying(events)

        self.assertEqual(alerts, [])

    def test_successful_logins_are_ignored(self):
        events = [
            self.make_event(
                minute,
                username,
                event_type="successful_login"
            )
            for minute, username in enumerate(
                ["admin", "root", "guest", "tonny", "ubuntu"]
            )
        ]

        alerts = detect_password_spraying(events)

        self.assertEqual(alerts, [])


if __name__ == "__main__":
    unittest.main()
