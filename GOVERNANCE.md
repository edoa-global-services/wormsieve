# Gouvernance

- Un mainteneur décide des fusions, des versions et du flux d'indicateurs.
- Décisions importantes discutées dans une issue publique.
- Continuité : **point faible actuel**, une seule personne. Désigner un second détenteur des accès (dépôt, PyPI,
  clé du flux) avant de viser le niveau « silver ».

## Feuille de route sur un an (indicative)
1. Publier, faire relire la sécurité, ajouter un corpus de faux positifs plus large.
2. Vérifier les signatures et la provenance ; couvrir PyPI à l'installation.
3. Plugins de règles, analyse incrémentale, surveillance en CI.
