"""Monitoring parsers, including the malformed inputs that broke earlier systems."""

from __future__ import annotations

from pathlib import Path

import pytest

from deizzen.system_monitor import (
    CpuTimes,
    Reading,
    TextReading,
    cpu_busy_ratio,
    parse_cpu_model,
    parse_meminfo,
    parse_net_dev,
    parse_os_release,
    parse_proc_stat,
    read_cpu_usage,
    read_disk,
    read_host_info,
    read_interfaces,
    read_load_average,
    read_memory,
    read_uptime_seconds,
)


class TestCpuStat:
    def test_parses_the_aggregate_line(self) -> None:
        times = parse_proc_stat("cpu  100 10 90 800 5 0 5 0 0 0\ncpu0 1 2 3 4\n")
        assert times == CpuTimes(busy=100 + 10 + 90 + 0 + 5, idle=800 + 5)

    @pytest.mark.parametrize("text", ["", "garbage", "cpu  1 2\n", "intr 1 2 3"])
    def test_malformed_input_returns_none(self, text: str) -> None:
        assert parse_proc_stat(text) is None

    def test_ratio_of_two_samples(self) -> None:
        before = CpuTimes(busy=100, idle=900)
        after = CpuTimes(busy=200, idle=1800)
        assert cpu_busy_ratio(before, after) == pytest.approx(0.1)

    def test_ratio_needs_time_to_pass(self) -> None:
        same = CpuTimes(busy=100, idle=900)
        assert cpu_busy_ratio(same, same) is None

    def test_ratio_handles_a_counter_reset(self) -> None:
        before = CpuTimes(busy=500, idle=500)
        after = CpuTimes(busy=100, idle=900)
        assert cpu_busy_ratio(before, after) is None

    def test_reading_of_a_missing_file_is_unavailable(self, tmp_path: Path) -> None:
        reading = read_cpu_usage(tmp_path / "stat", interval=0)
        assert isinstance(reading, Reading)
        assert reading.available is False
        assert "cannot read" in reading.detail

    def test_reading_of_garbage_is_unavailable(self, tmp_path: Path) -> None:
        target = tmp_path / "stat"
        target.write_text("nothing useful\n", encoding="utf-8")
        reading = read_cpu_usage(target, interval=0)
        assert reading.available is False
        assert "unexpected" in reading.detail


class TestMemory:
    def test_parses_meminfo(self) -> None:
        info = parse_meminfo("MemTotal:       8000000 kB\nMemAvailable:   2000000 kB\n")
        assert info is not None
        assert info.total_kib == 8000000
        assert info.available_kib == 2000000
        assert info.used_kib == 6000000
        assert info.used_ratio == pytest.approx(0.75)

    def test_falls_back_to_free_buffers_cache(self) -> None:
        info = parse_meminfo("MemTotal: 1000 kB\nMemFree: 100 kB\nBuffers: 50 kB\nCached: 150 kB\n")
        assert info is not None
        assert info.available_kib == 300

    @pytest.mark.parametrize("text", ["", "MemTotal: notanumber kB", "MemFree: 10 kB\n"])
    def test_malformed_input_returns_none(self, text: str) -> None:
        assert parse_meminfo(text) is None

    def test_missing_file_returns_none(self, tmp_path: Path) -> None:
        assert read_memory(tmp_path / "meminfo") is None


class TestOtherReadings:
    def test_uptime(self, tmp_path: Path) -> None:
        target = tmp_path / "uptime"
        target.write_text("12345.67 98765.43\n", encoding="utf-8")
        assert read_uptime_seconds(target) == pytest.approx(12345.67)

    def test_uptime_missing_or_empty(self, tmp_path: Path) -> None:
        assert read_uptime_seconds(tmp_path / "uptime") is None
        target = tmp_path / "uptime2"
        target.write_text("", encoding="utf-8")
        assert read_uptime_seconds(target) is None

    def test_load_average(self, tmp_path: Path) -> None:
        target = tmp_path / "loadavg"
        target.write_text("0.50 0.25 0.10 1/200 4242\n", encoding="utf-8")
        assert read_load_average(target) == (0.5, 0.25, 0.1)

    def test_load_average_missing(self, tmp_path: Path) -> None:
        assert read_load_average(tmp_path / "loadavg") is None

    def test_disk_usage_of_a_real_path(self, tmp_path: Path) -> None:
        info = read_disk(str(tmp_path))
        assert info is not None
        assert info.total_bytes > 0
        assert 0.0 <= info.used_ratio <= 1.0

    def test_disk_usage_of_a_missing_path(self, tmp_path: Path) -> None:
        assert read_disk(str(tmp_path / "nope")) is None


class TestHostInfo:
    def test_parses_os_release(self) -> None:
        values = parse_os_release(
            'NAME="Ubuntu"\nVERSION_ID="24.04"\nPRETTY_NAME="Ubuntu 24.04.1 LTS"\n'
        )
        assert values["NAME"] == "Ubuntu"
        assert values["VERSION_ID"] == "24.04"
        assert values["PRETTY_NAME"] == "Ubuntu 24.04.1 LTS"

    def test_parses_cpu_model(self) -> None:
        text = "processor\t: 0\nmodel name\t: AMD EPYC 7003\n"
        assert parse_cpu_model(text) == "AMD EPYC 7003"

    def test_cpu_model_unknown(self) -> None:
        assert parse_cpu_model("") == "unknown"

    def test_read_host_info_uses_the_supplied_files(self, tmp_path: Path) -> None:
        release = tmp_path / "os-release"
        release.write_text('PRETTY_NAME="Ubuntu 22.04.4 LTS"\nVERSION_ID="22.04"\nID=ubuntu\n')
        cpuinfo = tmp_path / "cpuinfo"
        cpuinfo.write_text("model name\t: Test CPU\n")
        info = read_host_info(os_release=release, cpuinfo=cpuinfo)
        assert info.os_id == "ubuntu"
        assert info.os_version == "22.04"
        assert info.os_release_name == "Ubuntu 22.04.4 LTS"
        assert info.cpu_model == "Test CPU"
        assert info.cpu_cores >= 1

    def test_missing_files_still_produce_a_host_info(self, tmp_path: Path) -> None:
        info = read_host_info(os_release=tmp_path / "x", cpuinfo=tmp_path / "y")
        assert info.os_version == "unknown"
        assert info.cpu_model == "unknown"


class TestNetwork:
    SAMPLE = (
        "Inter-|   Receive                                                |  Transmit\n"
        " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets\n"
        "    lo:       0       0    0    0    0     0          0         0        0       0\n"
        "  eth0:  1000000    1000    0    0    0     0          0         0   500000     500\n"
    )

    def test_parses_interface_counters(self) -> None:
        counters = parse_net_dev(self.SAMPLE)
        assert [entry.name for entry in counters] == ["lo", "eth0"]
        assert counters[1].rx_bytes == 1000000
        assert counters[1].tx_bytes == 500000

    def test_skips_lines_without_a_colon(self) -> None:
        assert parse_net_dev("heading only\n") == []

    def test_skips_short_lines(self) -> None:
        assert parse_net_dev("  eth0: 1 2 3\n") == []

    def test_reads_from_a_file(self, tmp_path: Path) -> None:
        target = tmp_path / "net_dev"
        target.write_text(self.SAMPLE, encoding="utf-8")
        assert len(read_interfaces(target)) == 2

    def test_missing_file_returns_empty(self, tmp_path: Path) -> None:
        assert read_interfaces(tmp_path / "net_dev") == []


def test_text_reading_helpers() -> None:
    assert TextReading.of("10.0.0.1", "test").available is True
    assert TextReading.unavailable("test", "why").available is False
