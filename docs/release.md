# Première publication (actions du mainteneur)

Les versions sont publiées sur GitHub et, depuis la 0.1.3, sur PyPI. Étapes, dont celles déjà faites :

1. Nom retenu : `wormsieve` (l'ancien nom de travail était déjà pris sur npm). Le 2026-12-30, il était libre sur
   npm, PyPI et crates.io, sans dépôt GitHub de ce nom. **À vérifier** : marques et noms de domaine. Un nom
   n'est réservé qu'à la publication, et npm peut refuser un nom jugé trop proche d'un autre.
2. Les mentions des composants embarqués sont générées à chaque construction
   (`scripts/gen_notices.py`) et publiées avec le binaire. Le texte des licences des composants compilés
   dans `cryptography` n'y figure pas, seulement leurs noms : **à vérifier** par un juriste.
3. Créer le dépôt ; protéger `main` (revue, contrôles obligatoires, commits signés) ; activer le
   signalement privé de vulnérabilités et l'analyse des secrets.
4. Renseigner `CODEOWNERS`, l'adresse du dépôt dans `docs/examples/wormsieve.yml` et le contact.
5. Autoriser les demandes de fusion créées par Actions (nécessaire à `nightly-intel`).
6. Sur PyPI : déclarer l'éditeur de confiance (`release.yml`, environnement `pypi`). Protéger cet
   environnement par une approbation.
7. Créer la clé du flux hors dépôt.
8. Pour publier : mettre la version à jour, pousser une étiquette `vX.Y.Z`, approuver l'environnement `pypi`,
   puis publier le brouillon de version GitHub.

Vérifier un fichier publié : `gh attestation verify <fichier> --repo <compte>/<dépôt>` (à confirmer lors de
la première publication).
