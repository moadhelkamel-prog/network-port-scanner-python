# Scanner de ports TCP en Python

**Auteur :** Moadh EL KAMEL — étudiant en Bachelor Cybersécurité et
Technologie Cloud (CSTC), EST Sidi Bennour (Université Chouaib Doukkali).

> **Projet personnel d'apprentissage.** Ce scanner a été écrit pour
> comprendre, en le codant moi-même, comment fonctionne un scan de ports
> TCP de base. Ce n'est pas un outil professionnel et il ne remplace pas
> des outils reconnus comme Nmap.

> ⚠️ **Note éthique : n'utilisez cet outil que sur des systèmes que vous
> possédez ou pour lesquels vous avez une autorisation explicite de
> test.** Scanner un réseau ou une machine sans autorisation peut être
> illégal et peut perturber les services visés.

## Objectif

Écrire, avec la seule bibliothèque standard de Python, un scanner de
ports TCP de type *TCP connect scan* : pour chaque port demandé, le
programme essaie d'ouvrir une connexion TCP classique, comme le ferait
un client normal. Si la connexion réussit, le port est considéré comme
ouvert.

## Fonctionnalités

- **Cibles variées** : un nom d'hôte (`localhost`), une adresse IP
  (`192.168.1.10`), une plage d'adresses (`192.168.1.1-10` ou
  `192.168.1.1-192.168.1.10`) ou un petit réseau CIDR
  (`192.168.1.0/30`). Le nombre d'hôtes est limité à 256 par scan.
- **Ports flexibles** : liste (`22,80,443`), plage (`1-1024`) ou
  mélange des deux (`22,80,8000-8010`).
- **Parallélisme contrôlé** : `--threads` règle le nombre de connexions
  simultanées (50 par défaut, 200 maximum).
- **Timeout réglable** : `--timeout` fixe le délai d'attente par
  connexion, en secondes (1,0 par défaut).
- **Nom de service probable** : déduit du numéro de port via
  `socket.getservbyport` (par exemple 80 → `http`, 22 → `ssh`).
- **Récupération de bannière** : si le service envoie un message dès la
  connexion (SSH, FTP, SMTP…), il est lu, nettoyé et affiché
  (`--no-banner` pour désactiver).
- **Sortie lisible ou JSON** : tableau texte par défaut, ou rapport
  JSON vers la sortie standard (`--json`) ou vers un fichier
  (`--json rapport.json`).
- **États distingués** : `open` (connexion réussie), `closed`
  (connexion refusée) et `filtered` (aucune réponse avant le timeout).

## Installation

Aucune dépendance externe : seul Python 3.10 ou plus récent est requis.

```bash
git clone <url-du-depot>
cd network-port-scanner-python
python3 scanner.py --help
```

## Utilisation

```bash
# Ports courants sur la machine locale (22,80,443,3389,8080 par défaut)
python3 scanner.py 127.0.0.1

# Liste de ports précise
python3 scanner.py 127.0.0.1 -p 22,80,443

# Plage de ports, timeout et parallélisme personnalisés
python3 scanner.py 192.168.1.10 -p 1-1024 --timeout 0.5 --threads 100

# Plage d'adresses (uniquement sur un réseau que vous administrez)
python3 scanner.py 192.168.1.1-10 -p 22,80,443

# Petit réseau CIDR
python3 scanner.py 192.168.1.0/30 -p 22,80

# Afficher aussi les ports fermés/filtrés
python3 scanner.py 127.0.0.1 -p 22,80,443 --show-closed

# Rapport JSON sur la sortie standard, ou dans un fichier
python3 scanner.py 127.0.0.1 -p 22,80,443 --json
python3 scanner.py 127.0.0.1 -p 22,80,443 --json rapport.json
```

## Exemple réel

Pour tester sans toucher à aucun réseau extérieur, j'ai démarré un
petit serveur temporaire sur ma propre machine, qui écoute sur le port
18080 et envoie une bannière à la connexion :

```python
import socket

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 18080))
srv.listen(5)
while True:
    conn, _ = srv.accept()
    with conn:
        conn.sendall(b"Bonjour, serveur de demonstration\r\n")
```

Puis j'ai scanné ce port (ouvert) et le port voisin 18081 (fermé).
Sortie réelle obtenue :

```console
$ python3 scanner.py 127.0.0.1 -p 18080,18081 --timeout 1
Hôte       Port   État  Service  Bannière
---------  -----  ----  -------  ---------------------------------
127.0.0.1  18080  open  inconnu  Bonjour, serveur de demonstration

1 port(s) ouvert(s) sur 2 testé(s), 1 hôte(s).
```

Le service est « inconnu » car le port 18080 n'a pas de service standard
associé : c'est la bannière qui donne l'information utile ici.

Le même scan en JSON (`--json`) :

```console
$ python3 scanner.py 127.0.0.1 -p 18080,18081 --timeout 1 --json
{
  "targets": [
    "127.0.0.1"
  ],
  "ports_scanned_per_host": 2,
  "generated_at": "2026-12-27T00:49:05.162486+00:00",
  "summary": {
    "hosts": 1,
    "ports_checked": 2,
    "open_ports": 1
  },
  "open_ports": [
    {
      "host": "127.0.0.1",
      "port": 18080,
      "state": "open",
      "service": "inconnu",
      "banner": "Bonjour, serveur de demonstration"
    }
  ]
}
```

(Le champ `generated_at` change évidemment à chaque exécution.)

## Tests

Les tests utilisent `unittest` (bibliothèque standard). Ils couvrent
l'analyse des ports et des cibles, le nettoyage des bannières, la
détection d'un vrai port ouvert sur `127.0.0.1` (serveur de test ouvert
par le test lui-même), un port fermé, et la structure du rapport JSON.

```bash
python3 -m unittest discover -s tests -v
```

Résultat obtenu lors du développement : 19 tests, tous verts (`OK`).

## Structure du projet

```
network-port-scanner-python/
├── scanner.py            # le scanner (CLI + logique)
├── tests/
│   └── test_scanner.py   # tests unitaires unittest
├── README.md
├── LICENSE
└── .gitignore
```

## Ce que j'ai appris

- Comment fonctionne un *TCP connect scan* : une connexion complète
  (`socket.create_connection`) suffit à savoir si un port accepte des
  connexions, et les erreurs (refus, timeout) renseignent sur l'état
  du port.
- La différence entre un port **fermé** (la machine répond et refuse)
  et un port **filtré** (aucune réponse, souvent un pare-feu).
- L'usage de `argparse` pour construire une interface en ligne de
  commande propre, avec aide et validation des arguments.
- Le parallélisme avec `ThreadPoolExecutor` : scanner port par port
  serait très lent dès qu'un timeout est atteint, mais il faut aussi
  limiter le nombre de threads pour ne pas saturer la machine ni la
  cible.
- La manipulation d'adresses IP avec le module `ipaddress` (plages,
  réseaux CIDR, adresses hôtes).
- Le *banner grabbing* passif : certains services se présentent dès la
  connexion, d'autres (HTTP) attendent que le client parle en premier.
- L'importance de valider et borner les entrées (ports 1-65535, nombre
  d'hôtes et de threads limités) et de nettoyer les données reçues du
  réseau avant de les afficher.
- Écrire des tests qui ouvrent un vrai socket local plutôt que de tout
  simuler, pour vérifier le comportement réel du scanner.

## Limites

- **TCP uniquement** : pas de scan UDP, pas de scan SYN « furtif »
  (qui demande des sockets bruts et des privilèges élevés). Chaque
  connexion est complète et donc visible dans les journaux de la cible.
- **Nom de service indicatif** : il est déduit du numéro de port, pas
  du service réellement en écoute. Un serveur web sur le port 22
  serait annoncé comme `ssh`.
- **Bannière passive seulement** : le scanner n'envoie aucune donnée ;
  les services qui attendent le client (HTTP, HTTPS) ne donneront pas
  de bannière.
- **États parfois ambigus** : un timeout peut venir d'un pare-feu, d'un
  hôte éteint ou d'un réseau lent ; l'état `filtered` reste une
  interprétation.
- **Portée volontairement réduite** : 256 hôtes et 200 threads maximum,
  pas de détection de système d'exploitation, pas d'analyse de
  vulnérabilités. Pour un audit réel, il faut un outil dédié et une
  autorisation formelle.

## Note éthique

Cet outil a été développé à des fins d'apprentissage et de test sur des
systèmes personnels ou de laboratoire. **Ne scannez que des systèmes
que vous possédez ou pour lesquels vous avez une autorisation explicite
de test.** Un scan non autorisé peut être illégal selon le pays et le
contexte, et peut être perçu comme une tentative d'intrusion.

## Licence

MIT — voir le fichier [LICENSE](LICENSE).
