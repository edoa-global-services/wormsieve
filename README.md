# WormSieve

Scanner défensif local contre les paquets malveillants et les vers de l'écosystème npm.

**État : première série de versions (0.1.4), jeune et peu éprouvée.** Licence [Apache-2.0](https://github.com/edoa-global-services/wormsieve/blob/main/LICENSE). Aucun outil ne détecte tout : lire [les limites](https://github.com/edoa-global-services/wormsieve/blob/main/docs/limitations.md).

## Installer

Programme prêt à lancer pour Windows, Linux et macOS : page
[Releases](https://github.com/edoa-global-services/wormsieve/releases/latest). Les programmes ne sont pas signés
par Microsoft ni par Apple : le système peut afficher un avertissement au premier lancement.

Avec Python 3.11 ou plus récent :

```
pip install wormsieve
wormsieve scan <dossier>
```

## Ce qui sort de la machine

Rien par défaut. Le registre npm est contacté par `npm` et `check`. `watch --webhook-env` envoie le
nom du dossier, le niveau, la règle et le chemin de chaque nouveau constat, jamais le contenu des
fichiers. `intel update` télécharge depuis l'adresse que vous indiquez.

Un rapport n'est écrit que dans le fichier donné par `--output`, qui doit ne pas exister. Les actions qui
modifient le projet ou les réglages demandent `--apply` et une confirmation.

Codes de retour : 0 rien au-dessus du seuil, 1 constats, 2 erreur ou refus. GitHub Actions :
[exemple de workflow](https://github.com/edoa-global-services/wormsieve/blob/main/docs/examples/wormsieve.yml).

## Utilisation

```
uv run wormsieve scan <dossier>                     # analyse en lecture seule
uv run wormsieve scan <dossier> --format pdf --output rapport.pdf   # json, markdown, sarif, cyclonedx
uv run wormsieve response <dossier>                 # procédure d'incident dans l'ordre sûr
uv run wormsieve baseline <dossier> --output reference.json
uv run wormsieve watch <dossier> --baseline reference.json --webhook-env ADRESSE_ALERTE
uv run wormsieve check <paquet>@<version>           # contacte le registre npm
uv run wormsieve explain WS-PER-001
uv run wormsieve intel status
uv run wormsieve mcp --root <dossier>               # serveur MCP en lecture seule
uv run wormsieve doctor <dossier>                  # réglages npm / pnpm / Yarn / Bun, sans rien modifier
uv run wormsieve npm install <paquet>              # simulation : le projet n'est pas modifié
uv run wormsieve npm --apply install <paquet>      # installation réelle, après confirmation
uv run wormsieve hook install --apply              # hook git pre-commit
```

`wormsieve npm` se lance depuis le dossier du projet (avec `uv run --project <chemin de wormsieve>`).
Il désactive les scripts d'installation, refuse les sources git et URL, et écarte les versions de moins
de 3 jours ou connues comme malveillantes. `--audit` journalise sans bloquer. Exceptions documentées :

```toml
# politique.toml, à passer avec --policy
min_age_days = 3
allow_remote = []
[[exception]]
name = "paquet"
version = "1.2.3"
reason = "correctif de sécurité urgent"
expires = 2027-01-15
```

Limites du contrôle : registre public npm seulement (pas de registre privé), pas de workspaces en
simulation, paquets natifs à reconstruire soi-même (`npm rebuild`) puisque leurs scripts sont désactivés.

- [Modèle de menaces](https://github.com/edoa-global-services/wormsieve/blob/main/docs/threat-model.md)
- [Règles et sources](https://github.com/edoa-global-services/wormsieve/blob/main/docs/detections.md)
- [Arborescence cible](https://github.com/edoa-global-services/wormsieve/blob/main/docs/arborescence.md)

Développement : `uv sync` puis `uv run pytest --cov`. Sous Windows, si le chemin du projet est très
long, placer l'environnement ailleurs avec `UV_PROJECT_ENVIRONMENT`.

Cet outil n'est ni un test d'intrusion ni une garantie de sécurité.

## Documents
[Limites](https://github.com/edoa-global-services/wormsieve/blob/main/docs/limitations.md) · [Menaces](https://github.com/edoa-global-services/wormsieve/blob/main/docs/threat-model.md) · [Règles](https://github.com/edoa-global-services/wormsieve/blob/main/docs/detections.md) ·
[Mesures](https://github.com/edoa-global-services/wormsieve/blob/main/docs/benchmarks.md) · [Comparaison](https://github.com/edoa-global-services/wormsieve/blob/main/docs/comparison.md) · [Flux](https://github.com/edoa-global-services/wormsieve/blob/main/docs/intel-process.md) ·
[Publication](https://github.com/edoa-global-services/wormsieve/blob/main/docs/release.md) · [Sécurité](https://github.com/edoa-global-services/wormsieve/blob/main/SECURITY.md) · [Contribuer](https://github.com/edoa-global-services/wormsieve/blob/main/CONTRIBUTING.md)
