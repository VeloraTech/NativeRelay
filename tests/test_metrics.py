import unittest

from nativerelay.metrics import (
    CpuUsageSampler, DiskIoSampler, NetworkIoSampler, parse_linux_diskstats,
    parse_linux_network_dev, sum_windows_physical_disk_rates,
    parse_windows_filesystem_disk_rates,
)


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


class DiskIoSamplerTests(unittest.TestCase):
    def test_first_sample_is_baseline(self):
        sampler = DiskIoSampler()
        self.assertEqual(sampler.sample(1000, 2000, now=1.0), (None, None))

    def test_calculates_bytes_per_second(self):
        sampler = DiskIoSampler()
        sampler.sample(1000, 2000, now=1.0)
        self.assertEqual(sampler.sample(3000, 5000, now=3.0), (1000.0, 1500.0))

    def test_counter_reset_reestablishes_baseline(self):
        sampler = DiskIoSampler()
        sampler.sample(1000, 2000, now=1.0)
        self.assertEqual(sampler.sample(10, 20, now=2.0), (None, None))
        self.assertEqual(sampler.sample(110, 220, now=3.0), (100.0, 200.0))

    def test_invalid_interval_is_unavailable(self):
        sampler = DiskIoSampler()
        sampler.sample(100, 100, now=1.0)
        self.assertEqual(sampler.sample(200, 200, now=1.0), (None, None))

    def test_unavailable_source_resets_old_baseline(self):
        sampler = DiskIoSampler()
        sampler.sample(100, 100, now=1.0)
        self.assertEqual(sampler.sample(None, None, now=2.0), (None, None))
        self.assertEqual(sampler.sample(200, 200, now=3.0), (None, None))
        self.assertEqual(sampler.sample(300, 400, now=4.0), (100.0, 200.0))


class WindowsDiskRateAggregationTests(unittest.TestCase):
    def test_windows_disk_rates_sum_devices_but_not_total_instance(self):
        records = [
            {"Name": "0 C:", "DiskReadBytesPersec": "100", "DiskWriteBytesPersec": "200"},
            {"Name": "1 D:", "DiskReadBytesPersec": 300, "DiskWriteBytesPersec": 400},
            {"Name": "_Total", "DiskReadBytesPersec": 9999, "DiskWriteBytesPersec": 9999},
        ]
        self.assertEqual(sum_windows_physical_disk_rates(records), (400, 600))

    def test_windows_disk_rates_are_unavailable_without_valid_devices(self):
        self.assertEqual(
            sum_windows_physical_disk_rates([{"Name": "_Total", "DiskReadBytesPersec": 10}]),
            (None, None),
        )


class LinuxDiskstatsParserTests(unittest.TestCase):
    def test_aggregates_whole_devices_and_excludes_partitions_and_virtual_layers(self):
        sample = (
            "   8       0 sda 10 0 100 0 20 0 200 0 0 0 0\n"
            "   8       1 sda1 5 0 50 0 10 0 100 0 0 0 0\n"
            " 259       0 nvme0n1 2 0 300 0 4 0 400 0 0 0 0\n"
            " 253       0 dm-0 1 0 999 0 1 0 999 0 0 0 0\n"
        )
        self.assertEqual(
            parse_linux_diskstats(sample, partitions={"sda1"}),
            (400 * 512, 600 * 512),
        )

    def test_malformed_rows_are_ignored(self):
        self.assertEqual(parse_linux_diskstats("not a diskstats row"), (None, None))


class WindowsFilesystemDiskRateTests(unittest.TestCase):
    def test_reads_cooked_values_as_rates_and_ignores_invalid_samples(self):
        records = [
            {"Path": r"\\host\filesystem disk activity(_total)\filesystem bytes read",
             "CookedValue": 0, "Status": 0},
            {"Path": r"\\host\filesystem disk activity(_total)\filesystem bytes written",
             "CookedValue": 149203.1119, "Status": 0},
            {"Path": r"\\host\filesystem disk activity(_total)\filesystem bytes written",
             "CookedValue": 999999, "Status": 1},
        ]
        self.assertEqual(parse_windows_filesystem_disk_rates(records), (0.0, 149203.11))

    def test_missing_or_invalid_counter_remains_unavailable(self):
        records = [
            {"Path": r"\\host\filesystem disk activity(_total)\filesystem bytes read",
             "CookedValue": "invalid", "Status": 0},
            {"Path": r"\\host\filesystem disk activity(_total)\filesystem bytes written",
             "CookedValue": 10, "Status": 2},
        ]
        self.assertEqual(parse_windows_filesystem_disk_rates(records), (None, None))



class NetworkIoSamplerTests(unittest.TestCase):
    def test_first_sample_establishes_baseline(self):
        sampler = NetworkIoSampler()
        self.assertEqual(sampler.sample(1000, 2000, now=1.0), (None, None))

    def test_calculates_received_and_sent_bytes_per_second(self):
        sampler = NetworkIoSampler()
        sampler.sample(1000, 2000, now=1.0)
        self.assertEqual(sampler.sample(5000, 8000, now=3.0), (2000.0, 3000.0))

    def test_counter_reset_reestablishes_baseline(self):
        sampler = NetworkIoSampler()
        sampler.sample(1000, 2000, now=1.0)
        self.assertEqual(sampler.sample(10, 20, now=2.0), (None, None))
        self.assertEqual(sampler.sample(110, 220, now=3.0), (100.0, 200.0))

    def test_unavailable_source_resets_baseline(self):
        sampler = NetworkIoSampler()
        sampler.sample(100, 100, now=1.0)
        self.assertEqual(sampler.sample(None, None, now=2.0), (None, None))
        self.assertEqual(sampler.sample(300, 400, now=3.0), (None, None))


class LinuxNetworkDevParserTests(unittest.TestCase):
    def test_aggregates_non_loopback_receive_and_transmit_bytes(self):
        sample = (
            "Inter-| Receive | Transmit\\n"
            " face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\\n"
            "    lo: 999 10 0 0 0 0 0 0 888 10 0 0 0 0 0 0\\n"
            "  eth0: 1000 20 0 0 0 0 0 0 2000 30 0 0 0 0 0 0\\n"
            "  wlan0: 3000 40 0 0 0 0 0 0 4000 50 0 0 0 0 0 0\\n"
        )
        self.assertEqual(parse_linux_network_dev(sample), (4000, 6000))

    def test_malformed_or_loopback_only_data_is_unavailable(self):
        self.assertEqual(parse_linux_network_dev("lo: 1 2 3"), (None, None))
        self.assertEqual(parse_linux_network_dev("not a counter row"), (None, None))

if __name__ == "__main__":
    unittest.main()
