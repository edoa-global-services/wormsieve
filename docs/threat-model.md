# Modèle de menaces

État : étape 6. Ce document décrit ce que WormSieve **vise** à couvrir ; ce qui est implémenté est
indiqué règle par règle dans [detections.md](detections.md).

## Ce qu'on protège
- Identifiants des postes et des CI (jetons npm et GitHub, clés cloud et SSH, secrets de CI).
- Intégrité des dépôts, des paquets publiés et du dossier personnel de l'utilisateur.

## Attaquant considéré
Il publie ou modifie un paquet (compte de mainteneur volé, dépôt ou CI détourné), puis se sert des
identifiants volés pour se propager. Il connaît l'outil : son code est public.

## Campagnes de référence
| Campagne | Date | Ce qu'elle impose à l'outil |
|---|---|---|
| Shai-Hulud 2.0 | nov. 2025 | hook preinstall, chargeur Bun, destruction de fichiers en dernier recours |
| axios / plain-crypto-js | 31 mars 2026 | dépendance ajoutée à une version légitime, hook postinstall, cheval de Troie |
| Mini Shai-Hulud (TanStack) | 11 mai 2026 | dépendance git, persistance .claude / .vscode, surveillant de jeton |
| ChainDrop (keyv, cacheable) | 4 août 2026 | publication par la CI légitime avec provenance valide, commande via Ethereum |
| tensorlake 0.5.144 | oct. 2026 | effacement du dossier personnel à la révocation du jeton, variante Windows |

Sources : voir [detections.md](detections.md). Le nombre de paquets touchés varie selon les éditeurs.

## Couvert (objectif)
- Version compromise connue, avant et après installation.
- Hooks d'installation, lanceurs, dépendances git ou URL.
- Persistance dans les agents IA, éditeurs, workflows, services utilisateur.
- Traces dans l'historique git ; aide à la réponse dans un ordre sûr.

## Non couvert
- Charge inédite sans comportement reconnaissable, ou obscurcie au-delà de l'analyse statique.
- Code qui n'agit qu'à l'exécution, ou instructions reçues d'un serveur de commande puis évaluées.
- Poste déjà compromis : un attaquant présent peut modifier WormSieve, son flux ou ses résultats.
- Binaires natifs et charges compilées (empreintes connues seulement).
- Compromission du registre, de GitHub, du fournisseur de CI ou de la publication de WormSieve.
- Vol déjà effectué : l'outil ne récupère ni n'annule rien.
- Exploitation de vulnérabilités (déléguée à OSV-Scanner).
- PyPI, Go, Cargo, Maven : inventaire d'abord ; la détection comportementale commence par npm.

## Limites actuelles (étape 5)

- SARIF et CycloneDX suivent les propriétés lues dans les documentations, mais n'ont pas été validés
  contre leurs schémas officiels. SARIF ne donne pas la ligne : la région est toujours la première.
- L'Action GitHub n'a jamais tourné sur GitHub. Le serveur MCP n'a pas été branché à un vrai client.
- Requêtes Sigma et KQL non testées sur un SIEM.
- Le flux n'a pas de clé de projet ni d'adresse officielle : `intel update` exige les vôtres.
- Surveillance : pas de création d'issue GitHub ; la planification se fait par cron ou par le workflow.
- Le flux de départ ne contient qu'une petite partie des versions compromises, et aucune clé de
  signature du projet n'existe encore : le flux livré vaut ce que vaut l'installation.
- Une empreinte ne reconnaît qu'un fichier identique.
- Archives : seuls les `.tgz` sont ouverts, pas les `.zip`, `.tar` ni `.whl`.
- Analyse statique par motifs de texte sur le code installé : un code bien camouflé lui échappe,
  et les fichiers de plus de 8 Mo ne sont pas analysés (signalés). Le code source du projet lui-même
  n'est pas passé à cette analyse.
- Historique git : les signatures sont repérées mais pas vérifiées ; dépôts distants et branches
  supprimées non consultés ; 5000 commits au plus.
- Provenance : la présence d'une attestation est lue, pas vérifiée cryptographiquement. La détection
  d'anomalies de publication est une fonction de la bibliothèque, pas encore appelée par une commande.
- Atteignabilité : estimation à partir des imports ; elle ne masque jamais un constat.
- Score : classement par priorité, pas une probabilité ; les poids sont choisis, pas calibrés.
- Contrôle d'installation : npm seulement, registre public seulement ; il ne protège pas une commande
  lancée sans passer par lui. Le cache npm de l'utilisateur n'est pas utilisé.
- La comparaison de capacités lit le texte : un code obscurci lui échappe. Elle n'est pas encore
  reliée à l'installation (étape 4).
- Noms imités : liste de référence choisie à la main et courte ; faux positifs et oublis possibles.
- Hook pre-commit : contournable avec `git commit --no-verify`.
- Sur le poste : crontab et tâches planifiées Windows non lues (signalé dans le rapport).
- Cursor, Gemini : formats ou abus non confirmés.

## Garanties de conception
- Aucun code analysé n'est exécuté. Lecture seule ; toute écriture exige `--apply` et une confirmation.
- Aucun envoi sans accord explicite ; secrets masqués (4 caractères et empreinte).
- Les entrées sont hostiles : liens symboliques, archives piégées, fichiers corrompus, noms et textes
  contenant des séquences de terminal ou des instructions visant un assistant IA (MCP).

## Risques propres à l'outil
| Risque | Parade prévue |
|---|---|
| Flux IOC falsifié ou rejoué | signature vérifiée hors ligne, refus d'une version plus ancienne |
| `guard` lance npm, qui peut exécuter des scripts | scripts désactivés par défaut pour toute installation via `guard` ; autorisation explicite |
| Délai et métadonnées demandent le registre | réseau annoncé et activé par l'utilisateur ; hors ligne, l'outil dit ce qu'il ne vérifie pas |
| « Rien trouvé » pris pour une preuve | chaque rapport liste ce qui n'a pas été analysé |
| Serveur MCP détourné par un texte analysé | lecture seule, contenu analysé renvoyé comme donnée échappée |

## Règle d'incident
Ne jamais révoquer le jeton GitHub en premier. Ordre : isoler du réseau → supprimer la persistance
(dont `gh-token-monitor`) → changer les accès depuis une machine saine → nettoyer → reconstruire →
auditer GitHub.

À intégrer au playbook (étape 5) :
- Faire une image ou une sauvegarde de la machine avant de la modifier.
- L'isolement ne suffit pas à lui seul : selon Datadog, Shai-Hulud 2.0 détruit des fichiers quand il ne
  trouve aucun jeton utilisable. Arrêter vite les processus suspects ; le comportement hors réseau de
  chaque variante est **à vérifier**.
