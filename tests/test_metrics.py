import unittest

from nativerelay.metrics import CpuUsageSampler


class CpuUsageSamplerTests(unittest.TestCase):
    def test_first_sample_is_baseline(self):
        sampler = CpuUsageSampler()
        self.assertIsNone(sampler.sample(100, 40))

    def test_calculates_busy_percentage_from_counter_delta(self):
        sampler = CpuUsageSampler()
        self.assertIsNone(sampler.sample(100, 40))
        self.assertEqual(sampler.sample(200, 90), 50.0)

    def test_idle_interval_returns_zero(self):
        sampler = CpuUsageSampler()
        sampler.sample(100, 80)
        self.assertEqual(sampler.sample(200, 180), 0.0)

    def test_invalid_or_non_monotonic_samples_are_unavailable(self):
        sampler = CpuUsageSampler()
        sampler.sample(100, 40)
        self.assertIsNone(sampler.sample(90, 30))
        self.assertEqual(sampler.sample(100, 40), 0.0)
        self.assertIsNone(sampler.sample(120, 20))


if __name__ == "__main__":
    unittest.main()
