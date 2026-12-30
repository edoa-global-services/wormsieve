# Arborescence cible

(n) = étape de livraison. Sans numéro : déjà présent.

```
wormsieve/
├── README.md  pyproject.toml  .gitignore
├── src/wormsieve/            étapes 2 à 6 faites ; plugins reste vide
│   ├── cli.py                (5)
│   ├── core/                 (2) modèles, moteur, accès fichiers sûr, masquage
│   ├── inventory/            (2)
│   ├── intel/                (2) flux et signature
│   ├── detect/               lifecycle, persistence (2) ; static, git_forensics,
│   │                         provenance, reachability, ci_hardening (4)
│   ├── guard/                (3) wrapper, config_doctor, typosquat, capability_diff, precommit
│   ├── score/                (4)
│   ├── respond/              (5) playbook, watch
│   ├── report/  mcp/  plugins/   (5)
├── rules/catalog.toml        catalogue des règles
│                             le flux est dans src/wormsieve/intel/data/iocs.yaml
├── uv.lock                   dépendances épinglées avec empreintes
├── scripts/                  gen_detections.py, gen_incidents.py, sign_feed.py, collect_intel.py
├── packaging/                build.py : binaire en un seul fichier (6)
├── tests/                    échantillons inertes générés par les tests ; corpus de faux positifs (4)
├── action.yml                (5)
├── docs/
│   ├── threat-model.md  detections.md  arborescence.md
│   ├── limitations.md  benchmarks.md  comparison.md  intel-process.md   (6)
│   ├── incidents/            (6) une fiche par campagne
│   └── legal/                (6) conditions, confidentialité, contrat type, licences
├── .github/                  (6) workflows ci, codeql, scorecard, dependency-review, release,
│                             nightly-intel ; CODEOWNERS ; dependabot ; modèles
└── SECURITY.md  CONTRIBUTING.md  CODE_OF_CONDUCT.md  GOVERNANCE.md  LICENSE   (6)
```
