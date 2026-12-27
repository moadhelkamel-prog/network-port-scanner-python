#!/usr/bin/env python3
"""Scanner de ports TCP simple (TCP connect scan).

Projet personnel d'apprentissage : on essaie d'ouvrir une connexion TCP
classique (comme le ferait un client normal) sur chaque port demandé.
Si la connexion réussit, le port est considéré comme ouvert.

Note éthique : n'utilisez cet outil que sur des systèmes que vous
possédez ou pour lesquels vous avez une autorisation explicite de test.
Scanner un réseau sans autorisation peut être illégal.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import socket
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone

# Limites volontaires : ce projet reste un outil d'apprentissage,
# pas un outil de scan massif.
MAX_HOSTS = 256
MAX_THREADS = 200
DEFAULT_PORTS = "22,80,443,3389,8080"
ETHICAL_NOTE = (
    "Note éthique : n'utilisez cet outil que sur des systèmes que vous "
    "possédez ou pour lesquels vous avez une autorisation explicite de test."
)


# ---------------------------------------------------------------------------
# Analyse des arguments (ports et cibles)
# ---------------------------------------------------------------------------

def parse_ports(spec: str) -> list[int]:
    """Transforme "22,80,443" ou "1-1024" (ou un mélange) en liste de ports.

    Exemples : "22,80" -> [22, 80] ; "8000-8002,80" -> [80, 8000, 8001, 8002]
    Lève ValueError si la spécification est invalide.
    """
    if not spec or not spec.strip():
        raise ValueError("aucun port spécifié")

    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            raise ValueError(f"spécification de ports invalide : {spec!r}")
        if "-" in part:
            start_text, _, end_text = part.partition("-")
            try:
                start, end = int(start_text), int(end_text)
            except ValueError:
                raise ValueError(f"plage de ports invalide : {part!r}") from None
            if start > end:
                raise ValueError(f"plage de ports inversée : {part!r}")
            ports.update(range(start, end + 1))
        else:
            try:
                ports.add(int(part))
            except ValueError:
                raise ValueError(f"port invalide : {part!r}") from None

    for port in ports:
        if not 1 <= port <= 65535:
            raise ValueError(f"port hors limites (1-65535) : {port}")
    return sorted(ports)


def expand_targets(spec: str) -> list[str]:
    """Transforme une cible en liste d'hôtes à scanner.

    Formes acceptées :
      - un nom d'hôte ou une IP : "localhost", "192.168.1.10"
      - une plage courte : "192.168.1.1-10"
      - une plage complète : "192.168.1.1-192.168.1.10"
      - un petit réseau CIDR : "192.168.1.0/30" (adresses hôtes uniquement)

    Le nombre d'hôtes est limité à MAX_HOSTS pour éviter les scans massifs.
    """
    spec = spec.strip()
    if not spec:
        raise ValueError("aucune cible spécifiée")

    # Cas CIDR, par exemple 192.168.1.0/30
    if "/" in spec:
        try:
            network = ipaddress.ip_network(spec, strict=False)
        except ValueError:
            raise ValueError(f"réseau CIDR invalide : {spec!r}") from None
        hosts = [str(ip) for ip in network.hosts()]
        if not hosts:  # /32 : hosts() renvoie déjà l'adresse, filet de sécurité
            hosts = [str(network.network_address)]
        if len(hosts) > MAX_HOSTS:
            raise ValueError(
                f"trop d'hôtes ({len(hosts)}), limite fixée à {MAX_HOSTS}"
            )
        return hosts

    # Cas plage d'adresses IP : le début doit être une IP valide.
    if "-" in spec:
        start_text, _, end_text = spec.partition("-")
        try:
            start_ip = ipaddress.ip_address(start_text.strip())
        except ValueError:
            # Ce n'est pas une plage d'IP (ex. nom d'hôte avec un tiret).
            return [spec]
        end_text = end_text.strip()
        try:
            if "." in end_text or ":" in end_text:
                end_ip = ipaddress.ip_address(end_text)
            else:
                # Plage courte : on remplace le dernier octet, ex. .1-10
                if not isinstance(start_ip, ipaddress.IPv4Address):
                    raise ValueError("plage courte réservée aux adresses IPv4")
                last_octet = int(end_text)
                if not 0 <= last_octet <= 255:
                    raise ValueError(f"dernier octet invalide : {end_text!r}")
                parts = str(start_ip).split(".")
                parts[-1] = str(last_octet)
                end_ip = ipaddress.ip_address(".".join(parts))
        except ValueError as exc:
            raise ValueError(f"plage d'adresses invalide : {spec!r} ({exc})") from None

        if int(end_ip) < int(start_ip):
            raise ValueError(f"plage d'adresses inversée : {spec!r}")
        count = int(end_ip) - int(start_ip) + 1
        if count > MAX_HOSTS:
            raise ValueError(f"trop d'hôtes ({count}), limite fixée à {MAX_HOSTS}")
        return [str(ipaddress.ip_address(int(start_ip) + i)) for i in range(count)]

    # Cas simple : un seul hôte (nom ou IP).
    return [spec]


# ---------------------------------------------------------------------------
# Scan d'un port
# ---------------------------------------------------------------------------

def service_name(port: int) -> str:
    """Nom probable du service d'après le numéro de port (ex. 80 -> http).

    C'est une simple correspondance connue (base locale du système),
    pas une preuve de ce qui tourne réellement sur le port.
    """
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "inconnu"


def sanitize_banner(data: bytes, max_length: int = 120) -> str:
    """Nettoie une bannière reçue pour l'afficher sans caractères de contrôle."""
    text = data.decode("utf-8", errors="replace")
    # On ne garde que les caractères imprimables et on compacte les espaces.
    cleaned = "".join(ch if ch.isprintable() else " " for ch in text)
    cleaned = " ".join(cleaned.split())
    return cleaned[:max_length]


def scan_port(host: str, port: int, timeout: float = 1.0,
              grab_banner: bool = True) -> dict:
    """Teste un port TCP sur un hôte et renvoie un dictionnaire de résultat.

    État possible : "open" (connexion réussie), "closed" (refusée ou
    erreur), "filtered" (aucune réponse avant le timeout).
    """
    result = {
        "host": host,
        "port": port,
        "state": "closed",
        "service": service_name(port),
        "banner": "",
    }
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            result["state"] = "open"
            if grab_banner:
                # Certains services envoient une bannière dès la connexion
                # (SSH, FTP, SMTP...). On écoute brièvement, sans rien
                # envoyer : les services qui attendent le client (HTTP)
                # ne donneront donc pas de bannière, c'est normal.
                sock.settimeout(min(timeout, 2.0))
                try:
                    data = sock.recv(1024)
                except OSError:
                    data = b""
                if data:
                    result["banner"] = sanitize_banner(data)
    except (socket.timeout, TimeoutError):
        result["state"] = "filtered"
    except OSError:
        # Connexion refusée, hôte injoignable, nom introuvable, etc.
        result["state"] = "closed"
    return result


def scan(targets: list[str], ports: list[int], timeout: float = 1.0,
         threads: int = 50, grab_banner: bool = True) -> list[dict]:
    """Scanne tous les couples (hôte, port) en parallèle, résultat trié."""
    if not 1 <= threads <= MAX_THREADS:
        raise ValueError(f"--threads doit être entre 1 et {MAX_THREADS}")

    jobs = [(host, port) for host in targets for port in ports]
    results: list[dict] = []
    with ThreadPoolExecutor(max_workers=threads) as executor:
        futures = [
            executor.submit(scan_port, host, port, timeout, grab_banner)
            for host, port in jobs
        ]
        for future in as_completed(futures):
            results.append(future.result())

    # Tri stable : ordre des cibles demandées, puis port croissant.
    order = {host: index for index, host in enumerate(targets)}
    results.sort(key=lambda r: (order.get(r["host"], 0), r["port"]))
    return results


# ---------------------------------------------------------------------------
# Présentation des résultats
# ---------------------------------------------------------------------------

def format_table(results: list[dict], show_closed: bool = False) -> str:
    """Affiche les résultats en tableau texte (ports ouverts par défaut)."""
    shown = results if show_closed else [r for r in results if r["state"] == "open"]
    if not shown:
        return "Aucun port ouvert trouvé."

    headers = ("Hôte", "Port", "État", "Service", "Bannière")
    rows = [
        (r["host"], str(r["port"]), r["state"], r["service"], r["banner"] or "-")
        for r in shown
    ]
    widths = [
        max(len(headers[i]), *(len(row[i]) for row in rows)) for i in range(len(headers))
    ]

    def line(cells: tuple[str, ...]) -> str:
        return "  ".join(cell.ljust(widths[i]) for i, cell in enumerate(cells)).rstrip()

    lines = [line(headers), line(tuple("-" * w for w in widths))]
    lines.extend(line(row) for row in rows)
    return "\n".join(lines)


def build_report(targets: list[str], ports: list[int],
                 results: list[dict]) -> dict:
    """Construit le rapport JSON : résumé + ports ouverts uniquement."""
    open_results = [r for r in results if r["state"] == "open"]
    return {
        "targets": targets,
        "ports_scanned_per_host": len(ports),
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "hosts": len(targets),
            "ports_checked": len(results),
            "open_ports": len(open_results),
        },
        "open_ports": open_results,
    }


# ---------------------------------------------------------------------------
# Interface en ligne de commande
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scanner.py",
        description=(
            "Scanner de ports TCP simple (TCP connect scan), "
            "projet personnel d'apprentissage."
        ),
        epilog=ETHICAL_NOTE,
    )
    parser.add_argument(
        "target",
        help="hôte, IP, plage (192.168.1.1-10) ou petit réseau CIDR (192.168.1.0/30)",
    )
    parser.add_argument(
        "-p", "--ports", default=DEFAULT_PORTS,
        help=f"ports à scanner, liste et/ou plage (défaut : {DEFAULT_PORTS})",
    )
    parser.add_argument(
        "--timeout", type=float, default=1.0,
        help="délai d'attente par connexion, en secondes (défaut : 1.0)",
    )
    parser.add_argument(
        "--threads", type=int, default=50,
        help=f"nombre de connexions en parallèle, 1 à {MAX_THREADS} (défaut : 50)",
    )
    parser.add_argument(
        "--no-banner", action="store_true",
        help="ne pas essayer de récupérer la bannière des services",
    )
    parser.add_argument(
        "--show-closed", action="store_true",
        help="afficher aussi les ports fermés/filtrés dans le tableau",
    )
    parser.add_argument(
        "--json", nargs="?", const="-", metavar="FICHIER",
        help="sortie JSON : vers FICHIER si précisé, sinon vers la sortie standard",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.timeout <= 0:
        parser.error("--timeout doit être strictement positif")
    if not 1 <= args.threads <= MAX_THREADS:
        parser.error(f"--threads doit être entre 1 et {MAX_THREADS}")

    try:
        targets = expand_targets(args.target)
        ports = parse_ports(args.ports)
    except ValueError as exc:
        parser.error(str(exc))

    results = scan(
        targets, ports,
        timeout=args.timeout,
        threads=args.threads,
        grab_banner=not args.no_banner,
    )
    report = build_report(targets, ports, results)

    if args.json == "-":
        # JSON seul sur la sortie standard, facile à rediriger ou à parser.
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0

    print(format_table(results, show_closed=args.show_closed))
    open_count = report["summary"]["open_ports"]
    print(
        f"\n{open_count} port(s) ouvert(s) sur "
        f"{report['summary']['ports_checked']} testé(s), "
        f"{len(targets)} hôte(s)."
    )

    if args.json:
        with open(args.json, "w", encoding="utf-8") as handle:
            json.dump(report, handle, indent=2, ensure_ascii=False)
            handle.write("\n")
        print(f"Rapport JSON écrit dans {args.json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
