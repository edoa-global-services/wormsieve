# Limites

WormSieve ne détecte pas tout. Une absence de constat ne prouve pas qu'un projet ou un poste est sain.

## Détection
- Analyse statique par motifs : un code bien camouflé, chiffré ou téléchargé à l'exécution peut passer.
- Flux d'indicateurs partiel, maintenu à la main à partir de sources publiques.
- Seuls les `.tgz` sont ouverts. Les fichiers de plus de 8 Mo ne passent pas l'analyse statique.
- Signatures de commits et attestations de provenance : présence lue, pas vérifiée.
- Écosystème principal : npm. Pour PyPI, Cargo et Go, seuls les fichiers de verrouillage sont comparés au flux.

## Prévention
- `wormsieve npm` protège seulement les commandes lancées à travers lui. Registre public uniquement.
- Le hook pre-commit se contourne avec `git commit --no-verify`.

## Non fait
- Règles ajoutées par plugins (YAML, Semgrep, YARA), intégration d'OSV-Scanner et GuardDog.
- Surveillance réseau pendant l'installation en CI (WS-RUN-001).
- Analyse des seuls changements, cache par empreinte, issues GitHub automatiques.

## Jamais vérifié à ce jour
- Détection sur de vraies attaques ; Linux et macOS ; Python 3.11 et 3.13.
- Workflows, Action et publication exécutés sur GitHub.
- SARIF et CycloneDX contre leurs schémas officiels ; requêtes Sigma et KQL sur un SIEM.
