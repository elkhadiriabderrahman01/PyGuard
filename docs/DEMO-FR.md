# Démonstration de PyGuard en trois minutes

**Question à présenter au professeur.** Comment deux requêtes HTTP sur le
même port TCP peuvent-elles recevoir des décisions différentes ?

Avant la séance, suivre le [guide de démarrage](WAF.md). Ouvrir deux onglets
sur le même poste. Utiliser les réglages initiaux et des données fictives.

| Durée | Manipulation | Résultat à expliquer |
| --- | --- | --- |
| 0:00–0:30 | Ouvrir le [tableau de bord](http://127.0.0.1:8765/) puis **Firewall rules**. | Les règles réseau portent sur les adresses, les ports et les protocoles. En observation, une décision BLOCK ne prouve pas que Linux a supprimé le paquet. |
| 0:30–1:00 | Ouvrir le [site via le WAF](http://127.0.0.1:8888/), saisir « réseau » et choisir **Rechercher**. | Le service répond HTTP 200. Le proxy a transmis la requête à l'application. |
| 1:00–1:30 | Cliquer sur **Tester /private**. | Le navigateur indique HTTP 403 et « Blocage WAF ». La règle sur le chemin intervient avant le site. |
| 1:30–2:00 | Revenir à **Web Application Firewall** et attendre cinq secondes. | Repérer GET, BLOCK, path_denied et 403. Le navigateur peut aussi demander des fichiers CSS ou JavaScript. |
| 2:00–2:30 | Utiliser **Simuler la connexion** avec les valeurs fictives proposées. | Le site accepte la requête POST sans créer de compte ni de session. |
| 2:30–3:00 | Afficher **Edit policy**, expliquer la limite de débit puis fermer sans enregistrer. | Par défaut, la 61e requête en 60 secondes déclenche un blocage de 120 secondes pour la même adresse cliente. |

## Conclusion orale

« Le pare-feu réseau examine les paquets IPv4. Le pare-feu applicatif examine
les requêtes HTTP qui passent par le port 8888. Le journal permet de relier
chaque décision à son motif. Le site d'origine reste accessible localement
sur le port 9000. Cette configuration sert à une démonstration pédagogique. »

Pour montrer les tests sans modifier la politique active, exécuter depuis la
racine du projet `.venv/bin/python -B -m unittest tests.test_waf -v`.
Le scénario de débit utilise une horloge simulée et un proxy temporaire.
Voir le [compte rendu des essais](VERIFICATION.md).
