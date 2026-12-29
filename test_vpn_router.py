import asyncio, os, pathlib, socket, tempfile, unittest


@unittest.skipUnless(os.name == "posix", "Linux selector and TUN device adapter")
class RouterIsolationTests(unittest.IsolatedAsyncioTestCase):
    async def test_leases_remain_bound_to_keys_across_release_and_restart(self):
        from server.vpn import DEFAULT, Router
        root = pathlib.Path(__file__).resolve().parent / ".local"
        with tempfile.TemporaryDirectory(dir=root) as directory:
            db = str(pathlib.Path(directory) / "leases.sqlite")
            left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
            router = Router(DEFAULT, fd=left.detach(), lease_db=db)
            try:
                first = router.allocate("key-a")
                address = first.offer["ipv4"]
                first.close()
                second = router.allocate("key-b")
                self.assertNotEqual(second.offer["ipv4"], address)
                returned = router.allocate("key-a")
                self.assertEqual(returned.offer["ipv4"], address)
            finally:
                router.close()
                right.close()
            left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
            router = Router(DEFAULT, fd=left.detach(), lease_db=db)
            try:
                self.assertEqual(router.allocate("key-a").offer["ipv4"], address)
                self.assertNotEqual(router.allocate("key-c").offer["ipv4"], address)
            finally:
                router.close()
                right.close()
