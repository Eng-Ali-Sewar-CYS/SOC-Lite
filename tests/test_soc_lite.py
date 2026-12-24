import unittest
from soc_lite import validate, render

class Tests(unittest.TestCase):
    def test_validation_and_escaping(self):
        event = {"timestamp":"2026-12-25T03:00:00+03:00","severity":"HIGH","source":"demo","category":"Web","message":"<script>alert(1)</script>"}
        events = validate([event])
        self.assertEqual(events[0]["timestamp"], "2026-12-25T00:00:00+00:00")
        result = render(events)
        self.assertIn("&lt;script&gt;", result)
        self.assertNotIn("<script>", result)
    def test_invalid(self):
        with self.assertRaises(ValueError):
            validate([{"timestamp":"no"}])
    def test_empty(self):
        self.assertIn("No events", render(validate([])))
if __name__ == "__main__":
    unittest.main()

