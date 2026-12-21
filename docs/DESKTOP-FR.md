# PyGuard Desktop — Guide en français

[Instructions de démarrage sous Windows](../LISEZ_MOI.txt)

### Deux modes d’exécution

- **Démonstration locale** — `demonstration.py` démarre l’application native PySide6 et trois services locaux. Le moteur IPv4 évalue huit entrées synthétiques. Le proxy traite quatre requêtes HTTP réelles. Les fichiers de configuration, la base et les journaux de la séance sont temporaires. Une modification de règle agit sur la copie enregistrée, sans recharger le moteur en cours. Une nouvelle séance repart des fichiers fournis. Le thème choisi et les CSV exportés sont conservés.
- **Mode complet** — Windows exécute le client graphique `desktop/PyGuard.pyw`. Une copie sous Ubuntu gère les règles, le journal persistant, les incidents et le filtrage HTTP. Le client lit l’API sur le port 8765. L’état « WSL connected » indique que l’API répond. Il ne prouve ni la capture de paquets ni l’activation du filtrage noyau.

### Structure du code

| Chemin | Rôle |
| --- | --- |
| `desktop/` | Fenêtre native, appels HTTP, graphiques, éditeurs de règles et d’incidents |
| `firewall/` et `config/rules.json` | Suivi des connexions, décision IPv4, politique ordonnée et compilation pour nftables |
| `security/` | Détection de comportements suspects, blocages temporaires et enrichissement facultatif |
| `audit/` | Événements SQLite, corrélation et historique des incidents |
| `waf/` | Proxy local, règles HTTP, limites, journal et API de gestion |
| `dashboard.py` et `web/` | API FastAPI commune, console Web et site pédagogique |
| `main.py` et `live_capture.py` | Commandes réseau et observation avec Scapy |
| `tests/` et `desktop/check_desktop.py` | Essais du moteur, de l’API, du proxy et de l’interface |
| `maintenance.py`, `deploy.py`, `serve.py`, `install.sh` | Outils facultatifs pour Ubuntu, inutiles pour la démonstration |

### Tests sous Windows

Après l’installation décrite dans LISEZ_MOI.txt, fermer toute démonstration et lancer dans PowerShell depuis le dossier PyGuard.

```powershell
.\.venv\Scripts\python.exe demonstration.py --check
.\.venv\Scripts\python.exe desktop\check_desktop.py
```

Le premier contrôle compare les réponses du site et du proxy, puis vérifie les deux journaux via l’API. Le second teste les composants Qt avec des données fictives.

### Mode complet avec Ubuntu sous WSL 2

Cette partie est facultative. Cloner le dépôt ou extraire une seconde copie sous Ubuntu, dans le système de fichiers Linux, avec Python 3.11 ou ultérieur et venv. Les deux systèmes utilisent des environnements Python distincts. Depuis la racine de la copie Ubuntu, initialiser la base locale et vérifier la politique.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -B -m unittest discover -v
.venv/bin/python main.py policy preview
.venv/bin/python -c "from settings import DATABASE as db; from audit.event_logger import EventLogger; from audit.incident_manager import IncidentManager; EventLogger(db); IncidentManager(db)"
```

Exécuter ensuite chaque commande dans un terminal Ubuntu distinct, depuis le même dossier. Les trois services écoutent sur 127.0.0.1.

```bash
.venv/bin/python dashboard.py
.venv/bin/python -m waf.demo
.venv/bin/python -m waf
```

Dans la copie Windows préparée avec requirements-demo.txt, ouvrir PowerShell et lancer le client.

```powershell
.\.venv\Scripts\python.exe desktop\PyGuard.pyw
```

La base est vide au premier lancement. Consulter http://127.0.0.1:8888/ pour envoyer une requête au proxy. Il relaie les requêtes admises au site sur le port 9000. Les changements du WAF prennent effet au redémarrage du proxy. Fermer le client et utiliser Ctrl+C dans les terminaux Ubuntu pour arrêter les services.

### Portée

L’API de gestion est destinée à une machine locale de confiance, sans authentification. Ne pas exposer les ports. Le site d’origine est accessible localement pour la comparaison. Seules les requêtes adressées au proxy sont contrôlées. Les signatures du WAF sont heuristiques et le proxy ne déchiffre pas HTTPS.

La console n’active pas automatiquement la capture ni nftables. L’observation et le blocage effectif au niveau du noyau Linux sont distincts. Aucune modification du pare-feu système n’est requise pour évaluer ce projet. Les tests privilégiés de `tests/nft_isolated.py` ne font pas partie de la suite standard.
