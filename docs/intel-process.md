# Flux d'indicateurs

## Objectif de délai
Ajouter une campagne publiée par une source fiable sous **24 à 48 heures**. C'est un objectif, pas une
garantie : avec un seul mainteneur, il ne sera pas toujours tenu.

## Étapes
1. Veille : chaque nuit, `scripts/collect_intel.py` interroge OSV sur les paquets déjà suivis et ouvre une
   demande de fusion. Les nouvelles campagnes se repèrent à la main.
2. Vérification humaine : au moins une source publique lisible par indicateur. Une version « 0.0.1-security »
   est le paquet de remplacement de npm, pas une version malveillante.
3. Saisie dans `iocs.yaml` : source, date, confiance, date de réévaluation. Incrémenter `sequence`.
4. Signature hors dépôt avec `scripts/sign_feed.py`, puis publication.
5. Retrait : une entrée fausse est supprimée dans une nouvelle séquence, et l'erreur est notée.

La clé privée du projet n'existe pas encore : la créer sur une machine saine, la garder hors ligne.
