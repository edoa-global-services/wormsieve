# Contribuer

```
uv sync --frozen
uv run ruff check . && uv run ruff format --check .
uv run mypy
uv run pytest --cov
```

- Défensif seulement : aucun code de propagation, d'exfiltration ou de charge utile. Échantillons inertes et
  synthétiques.
- Le code analysé n'est jamais exécuté.
- Toute nouvelle fonction vient avec ses tests ; tout bogue corrigé avec un test de non-régression.
- Une règle a un identifiant, une source (ou le statut « à vérifier ») et ses faux positifs dans
  `rules/catalog.toml`, puis `python scripts/gen_detections.py`.
- Un indicateur a une source publique ; puis `uv run python scripts/gen_incidents.py`.
- Une dépendance nouvelle se justifie et reste épinglée dans `uv.lock`.
- Demandes de fusion petites, commits signés.
- Toute contribution est apportée sous la licence Apache-2.0 du projet (voir `LICENSE`, section 5).
