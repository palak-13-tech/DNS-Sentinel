"""Unit tests for core.entropy."""
import unittest

from core.entropy import calculate_shannon_entropy


class EntropyTests(unittest.TestCase):
    def test_empty_and_uniform_strings(self):
        self.assertEqual(calculate_shannon_entropy(""), 0.0)
        self.assertEqual(calculate_shannon_entropy("aaaa"), 0.0)

    def test_case_insensitivity_and_higher_entropy_for_varied_labels(self):
        self.assertEqual(calculate_shannon_entropy("AbCd"), calculate_shannon_entropy("abcd"))
        self.assertGreater(
            calculate_shannon_entropy("x7v9q2m8k4p6b3n5"),
            calculate_shannon_entropy("google"),
        )


if __name__ == "__main__":
    unittest.main()
