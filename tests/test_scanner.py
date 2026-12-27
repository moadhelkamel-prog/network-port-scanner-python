"""Tests unitaires du scanner (unittest, bibliothèque standard uniquement).

Lancer depuis la racine du projet :
    python3 -m unittest discover -s tests -v
"""

import json
import socket
import sys
import threading
import unittest
from pathlib import Path

# Permet d'importer scanner.py depuis la racine du projet.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import scanner


class TestParsePorts(unittest.TestCase):
    def test_liste_simple(self):
        self.assertEqual(scanner.parse_ports("22,80,443"), [22, 80, 443])

    def test_plage(self):
        self.assertEqual(scanner.parse_ports("8000-8003"), [8000, 8001, 8002, 8003])

    def test_melange_trie_sans_doublon(self):
        self.assertEqual(
            scanner.parse_ports("443,80,8000-8001,80"),
            [80, 443, 8000, 8001],
        )

    def test_espaces_toleres(self):
        self.assertEqual(scanner.parse_ports(" 22 , 80 "), [22, 80])

    def test_ports_invalides(self):
        for spec in ("", "abc", "0", "65536", "100-50", "22,,80", "-5"):
            with self.subTest(spec=spec):
                with self.assertRaises(ValueError):
                    scanner.parse_ports(spec)


class TestExpandTargets(unittest.TestCase):
    def test_ip_unique(self):
        self.assertEqual(scanner.expand_targets("192.168.1.10"), ["192.168.1.10"])

    def test_nom_hote(self):
        self.assertEqual(scanner.expand_targets("localhost"), ["localhost"])

    def test_nom_hote_avec_tiret(self):
        self.assertEqual(scanner.expand_targets("mon-serveur"), ["mon-serveur"])

    def test_plage_courte(self):
        self.assertEqual(
            scanner.expand_targets("192.168.1.1-3"),
            ["192.168.1.1", "192.168.1.2", "192.168.1.3"],
        )

    def test_plage_complete(self):
        self.assertEqual(
            scanner.expand_targets("192.168.1.1-192.168.1.2"),
            ["192.168.1.1", "192.168.1.2"],
        )

    def test_cidr_petit_reseau(self):
        # /30 : 2 adresses hôtes (.1 et .2), réseau et broadcast exclus.
        self.assertEqual(
            scanner.expand_targets("192.168.1.0/30"),
            ["192.168.1.1", "192.168.1.2"],
        )

    def test_cibles_invalides(self):
        for spec in ("", "192.168.1.10-5", "192.168.1.0/33", "10.0.0.0/16"):
            with self.subTest(spec=spec):
                with self.assertRaises(ValueError):
                    scanner.expand_targets(spec)


class TestHelpers(unittest.TestCase):
    def test_service_connu(self):
        self.assertEqual(scanner.service_name(80), "http")
        self.assertEqual(scanner.service_name(22), "ssh")

    def test_sanitize_banner(self):
        banner = scanner.sanitize_banner(b"SSH-2.0-OpenSSH\r\n\x00\xff suite")
        self.assertIn("SSH-2.0-OpenSSH", banner)
        self.assertNotIn("\r", banner)
        self.assertNotIn("\x00", banner)

    def test_threads_hors_limites(self):
        with self.assertRaises(ValueError):
            scanner.scan(["127.0.0.1"], [80], threads=0)
        with self.assertRaises(ValueError):
            scanner.scan(["127.0.0.1"], [80], threads=scanner.MAX_THREADS + 1)


class LocalServer:
    """Petit serveur TCP local qui envoie une bannière à la connexion."""

    def __init__(self, banner=b"Bonjour, serveur de test\r\n"):
        self.banner = banner
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))  # port 0 = port libre choisi par l'OS
        self.sock.listen(5)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def _serve(self):
        self.sock.settimeout(0.2)
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                conn.sendall(self.banner)

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._stop.set()
        self.sock.close()
        self._thread.join(timeout=2)


def free_closed_port() -> int:
    """Renvoie un port local libre, donc fermé une fois le socket refermé."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class TestScanLocalhost(unittest.TestCase):
    def test_port_ouvert_detecte_avec_banniere(self):
        with LocalServer() as server:
            result = scanner.scan_port("127.0.0.1", server.port, timeout=2.0)
        self.assertEqual(result["state"], "open")
        self.assertEqual(result["port"], server.port)
        self.assertIn("Bonjour, serveur de test", result["banner"])

    def test_port_ferme_non_detecte_comme_ouvert(self):
        result = scanner.scan_port("127.0.0.1", free_closed_port(), timeout=2.0)
        self.assertEqual(result["state"], "closed")
        self.assertEqual(result["banner"], "")

    def test_scan_et_rapport_json(self):
        closed_port = free_closed_port()
        with LocalServer() as server:
            results = scanner.scan(
                ["127.0.0.1"], [server.port, closed_port],
                timeout=2.0, threads=2,
            )
            report = scanner.build_report(
                ["127.0.0.1"], [server.port, closed_port], results
            )

        # Structure du rapport JSON.
        self.assertEqual(report["targets"], ["127.0.0.1"])
        self.assertEqual(report["ports_scanned_per_host"], 2)
        self.assertEqual(report["summary"]["hosts"], 1)
        self.assertEqual(report["summary"]["ports_checked"], 2)
        self.assertEqual(report["summary"]["open_ports"], 1)
        self.assertEqual(len(report["open_ports"]), 1)
        entry = report["open_ports"][0]
        self.assertEqual(
            set(entry), {"host", "port", "state", "service", "banner"}
        )
        self.assertEqual(entry["port"], server.port)
        self.assertEqual(entry["state"], "open")

        # Le rapport doit être sérialisable en JSON et relisible.
        reparsed = json.loads(json.dumps(report))
        self.assertEqual(reparsed["summary"]["open_ports"], 1)

    def test_tableau_contient_le_port_ouvert(self):
        with LocalServer() as server:
            results = scanner.scan(["127.0.0.1"], [server.port], timeout=2.0)
        table = scanner.format_table(results)
        self.assertIn(str(server.port), table)
        self.assertIn("open", table)


if __name__ == "__main__":
    unittest.main()
