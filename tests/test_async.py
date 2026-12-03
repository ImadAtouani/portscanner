import asyncio
import importlib.util
import unittest
from unittest import mock

from test_scanner import FakeService, free_port
from test_udp import FakeUDPService, free_udp_port

from portscanner import async_scanner
from portscanner.async_scanner import (
    async_scan_port,
    async_udp_scan_port,
    max_concurrency,
    run_scan,
)
from portscanner.cli import main
from portscanner.scanner import PortResult, scan_many

HAS_RESOURCE = importlib.util.find_spec("resource") is not None


class AsyncScanPortTest(unittest.TestCase):
    def test_open_with_banner(self):
        service = FakeService()
        try:
            result = asyncio.run(async_scan_port("127.0.0.1", service.port, timeout=2))
        finally:
            service.close()
        self.assertEqual((result.state, result.banner), ("open", "SSH-2.0-FakeSSH_1.0"))

    def test_no_banner(self):
        service = FakeService()
        try:
            result = asyncio.run(async_scan_port("127.0.0.1", service.port, timeout=2, banner=False))
        finally:
            service.close()
        self.assertEqual((result.state, result.banner), ("open", ""))

    def test_closed(self):
        # Timeout large : sous Windows, un refus sur localhost met ~2 s à arriver
        self.assertEqual(asyncio.run(async_scan_port("127.0.0.1", free_port(), timeout=3)).state, "closed")

    def test_timeout_means_filtered(self):
        async def never_answers(*args, **kwargs):
            await asyncio.sleep(10)

        with mock.patch("asyncio.open_connection", never_answers):
            result = asyncio.run(async_scan_port("192.0.2.1", 80, timeout=0.1))
        self.assertEqual(result.state, "filtered")


class AsyncUdpTest(unittest.TestCase):
    def test_reply_means_open(self):
        service = FakeUDPService()
        try:
            result = asyncio.run(async_udp_scan_port("127.0.0.1", service.port, timeout=1))
        finally:
            service.close()
        self.assertEqual((result.state, result.protocol, result.banner), ("open", "udp", "PONG hello"))

    def test_icmp_unreachable_means_closed(self):
        self.assertEqual(asyncio.run(async_udp_scan_port("127.0.0.1", free_udp_port(), 1)).state, "closed")

    def test_silence_means_open_filtered(self):
        service = FakeUDPService(reply=None)
        try:
            result = asyncio.run(async_udp_scan_port("127.0.0.1", service.port, timeout=0.3))
        finally:
            service.close()
        self.assertEqual(result.state, "open|filtered")

    def test_windows_port_unreachable_error(self):
        error = OSError(22, "port unreachable")
        error.winerror = async_scanner.ERROR_PORT_UNREACHABLE
        self.assertTrue(async_scanner._udp_port_closed(error))
        self.assertFalse(async_scanner._udp_port_closed(OSError(65, "no route to host")))


class RunScanTest(unittest.TestCase):
    def test_concurrency_is_bounded(self):
        in_flight = peak = 0

        async def fake_probe(ip, port, timeout, banner):
            nonlocal in_flight, peak
            in_flight += 1
            peak = max(peak, in_flight)
            await asyncio.sleep(0.01)
            in_flight -= 1
            return PortResult(port, "closed")

        results = []
        with mock.patch.object(async_scanner, "async_scan_port", fake_probe):
            asyncio.run(run_scan(["10.0.0.1", "10.0.0.2"], range(1, 101), concurrency=7,
                                 on_result=lambda ip, r: results.append((ip, r.port))))
        self.assertEqual(peak, 7)
        self.assertEqual(len(results), 200)
        self.assertEqual(len(set(results)), 200)  # chaque couple (ip, port) testé une seule fois

    def test_rejects_syn(self):
        with self.assertRaises(ValueError):
            asyncio.run(run_scan(["127.0.0.1"], [80], scan_type="syn"))


class EnginesAgreeTest(unittest.TestCase):
    """Les deux moteurs doivent produire exactement le même rapport."""

    def test_tcp(self):
        services = [FakeService(), FakeService(b"220 FakeFTP\r\n")]
        ports = sorted([s.port for s in services] + [free_port(), free_port()])
        try:
            reports = {engine: scan_many(["127.0.0.1"], ports, threads=10, timeout=3, engine=engine)[0]
                       for engine in ("threads", "asyncio")}
        finally:
            for s in services:
                s.close()
        threads, aio = reports["threads"], reports["asyncio"]
        self.assertEqual(aio.open_ports, threads.open_ports)
        self.assertEqual((aio.closed, aio.filtered), (threads.closed, threads.filtered))
        self.assertEqual(len(aio.open_ports), 2)

    def test_udp(self):
        talker, mute = FakeUDPService(), FakeUDPService(reply=None)
        ports = sorted([talker.port, mute.port, free_udp_port()])
        try:
            reports = {engine: scan_many(["127.0.0.1"], ports, threads=3, timeout=0.5,
                                         scan_type="udp", engine=engine)[0]
                       for engine in ("threads", "asyncio")}
        finally:
            talker.close()
            mute.close()
        threads, aio = reports["threads"], reports["asyncio"]
        self.assertEqual(aio.open_ports, threads.open_ports)
        self.assertEqual(aio.open_filtered_ports, threads.open_filtered_ports)
        self.assertEqual(aio.closed, threads.closed)

    def test_unknown_engine(self):
        with self.assertRaises(ValueError):
            scan_many(["127.0.0.1"], [80], engine="gevent")


class MaxConcurrencyTest(unittest.TestCase):
    @unittest.skipUnless(HAS_RESOURCE, "module resource absent (Windows)")
    def test_clamped_by_file_limit(self):
        import resource

        with mock.patch.object(resource, "getrlimit", return_value=(256, 256)), \
             mock.patch.object(resource, "setrlimit") as setrlimit:
            self.assertEqual(max_concurrency(5000), 256 - async_scanner.FD_MARGIN)
        setrlimit.assert_called_once_with(resource.RLIMIT_NOFILE, (256, 256))

    @unittest.skipUnless(HAS_RESOURCE, "module resource absent (Windows)")
    def test_soft_limit_raised(self):
        import resource

        with mock.patch.object(resource, "getrlimit", return_value=(1024, 65536)), \
             mock.patch.object(resource, "setrlimit") as setrlimit:
            self.assertEqual(max_concurrency(5000), 5000)
        setrlimit.assert_called_once_with(resource.RLIMIT_NOFILE, (5000 + async_scanner.FD_MARGIN, 65536))

    @unittest.skipIf(HAS_RESOURCE, "Windows uniquement")
    def test_windows_unbounded(self):
        self.assertEqual(max_concurrency(5000), 5000)


class CliEngineTest(unittest.TestCase):
    def test_asyncio_engine(self):
        service = FakeService()
        try:
            code = main(["127.0.0.1", "-e", "asyncio", "-p", str(service.port), "--timeout", "1"])
        finally:
            service.close()
        self.assertEqual(code, 0)

    def test_syn_with_asyncio_rejected(self):
        self.assertEqual(main(["127.0.0.1", "-s", "syn", "-e", "asyncio", "-p", "80"]), 2)

    def test_zero_concurrency_rejected(self):
        self.assertEqual(main(["127.0.0.1", "-t", "0", "-p", "80"]), 2)


if __name__ == "__main__":
    unittest.main()
