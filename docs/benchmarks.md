# Mesures

Première mesure, le 2026-12-30, sur un seul poste Windows 11 avec Python 3.12. Ce n'est pas un
banc d'essai reproductible et elle ne mesure **que les fausses alertes et la durée**, pas le taux de
détection sur de vraies attaques.

Échantillon : installation npm sans scripts de `express@4.21.2`, `esbuild@0.24.2`,
`typescript@5.7.3`, `webpack@5.97.1`, `axios@1.14.0`, `@aws-sdk/client-s3@3.700.0`
(268 paquets, environ 8 900 fichiers), présumés sains.

| Mesure | Résultat |
|---|---|
| Constats « IOC confirmé » ou « comportement fort » | 0 |
| Constats heuristiques | 11 (10 références à des fichiers d'identifiants, 1 hook d'installation) |
| Score de risque du dépôt | 8 sur 100 |
| Durée de l'analyse | 66 s |
| Fichiers non analysés | 1 (plus de 8 Mo) |

Les règles ont été corrigées après une première passe sur ce même échantillon : ces chiffres sont
donc optimistes pour d'autres paquets.
