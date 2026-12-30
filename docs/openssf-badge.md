# Badge OpenSSF Best Practices

Critères lus le 2026-12-30 : https://www.bestpractices.dev/en/criteria/0 et /criteria/1.
Aucun badge n'est demandé : la demande se fait après publication.

## Niveau « passing »
| Critères | État |
|---|---|
| description, contribution, documentation | prêt |
| licence FLOSS et son emplacement | prêt : Apache-2.0, fichier `LICENSE` |
| dépôt public, HTTPS, discussion, historique | à la publication |
| versions uniques, notes de version | `CHANGELOG.md` prêt ; à tenir |
| signalement de bogues et de vulnérabilités, réponse sous 14 jours | procédure écrite ; à tenir |
| construction, tests, politique de tests, avertissements | prêt |
| analyse statique (ruff, mypy, CodeQL) | prêt ; CodeQL tournera sur GitHub |
| cryptographie (bibliothèque reconnue, Ed25519) | prêt |
| aucun secret publié, pas de vulnérabilité ancienne ouverte | à surveiller |

## Niveau « silver » (principaux écarts)
- Continuité sous une semaine si le mainteneur disparaît : **impossible à une seule personne**, il en faut deux.
- Versions signées avec vérification documentée : attestations prévues, à vérifier.
- Construction reproductible à l'octet près : non testée.
- Dossier d'assurance sécurité : le modèle de menaces existe, l'argumentaire reste à écrire.
