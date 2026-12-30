# Licence : Apache-2.0 retenue

Choix fait le 2026-12-30 : **A, Apache-2.0** (fichier `LICENSE`). La comparaison reste ci-dessous pour mémoire.

> **Brouillon à faire valider par un juriste avant tout usage.** Les champs `[…]` sont à compléter.

| | A. Apache-2.0 | B. AGPL-3.0 |
|---|---|---|
| Réutilisation commerciale | oui, y compris fermée | oui, mais les modifications restent ouvertes |
| Service en ligne bâti sur le code | aucune obligation de publier | code source à fournir aux utilisateurs du service |
| Brevets | accord explicite | accord explicite |
| Adoption en entreprise | en général plus facile | souvent freinée par les politiques internes |

Source des conditions : https://choosealicense.com/licenses/ (lu le 2026-12-30). La dernière ligne est une
appréciation, pas un fait sourcé.

**Recommandation : A, Apache-2.0.** Un outil de sécurité gagne à être adopté et intégré partout, et les
revenus visés viennent des services. Choisir B si la priorité est d'empêcher un concurrent d'en faire un
service fermé. Changer de licence plus tard demande l'accord de tous les contributeurs.

Dépendances à vérifier avant publication : PyYAML, cryptography, et PyInstaller (utilisé pour le binaire).
