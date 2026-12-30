# Règles de détection et sources

Fichier généré par `scripts/gen_detections.py` : modifier `rules/catalog.toml`.
Sources lues le 2026-12-30.
Le niveau indiqué est celui que la règle pourra annoncer au mieux dans son cas nominal.

## WS-GRD-001 — Version publiée depuis moins que le délai configuré (défaut 3 jours)

- Fonction : guard (étape 3)
- Confiance : heuristique
- Implémentée : oui
- État de la source : sourcé
- Sources : [snyk-axios](https://snyk.io/blog/axios-npm-package-compromised-supply-chain-attack-delivers-cross-platform/), [npm-config](https://docs.npmjs.com/cli/v12/using-npm/config)
- Faux positifs / réserves : Correctifs urgents : exception datée et motivée.

## WS-GRD-002 — Paquet ou version présent dans le flux IOC

- Fonction : guard (étape 3)
- Confiance : IOC confirmé
- Implémentée : oui
- État de la source : sourcé
- Sources : [datadog-chaindrop](https://securitylabs.datadoghq.com/articles/npm-worm-compromises-popular-npm-packages/), [csa-axios](https://www.csa.gov.sg/alerts-and-advisories/advisories/ad-2026-002/), [ossf-malicious](https://github.com/ossf/malicious-packages)
- Faux positifs / réserves : Entrée de flux retirée ou périmée.

## WS-GRD-003 — Hook d'installation exécutant un fichier contenu dans le paquet

- Fonction : guard (étape 3)
- Confiance : comportement fort
- Implémentée : oui
- État de la source : sourcé
- Sources : [step-chaindrop](https://www.stepsecurity.io/blog/chaindrop-npm-worm), [snyk-axios](https://snyk.io/blog/axios-npm-package-compromised-supply-chain-attack-delivers-cross-platform/), [datadog-sh2](https://securitylabs.datadoghq.com/articles/shai-hulud-2.0-npm-worm/)
- Faux positifs / réserves : esbuild, sharp, node-gyp, puppeteer : liste d'exceptions à vérifier version par version.

## WS-GRD-004 — Dépendance git ou URL distante hors liste blanche

- Fonction : guard (étape 3)
- Confiance : comportement fort
- Implémentée : oui
- État de la source : sourcé
- Sources : [step-mini](https://www.stepsecurity.io/blog/mini-shai-hulud-is-back-a-self-spreading-supply-chain-attack-hits-the-npm-ecosystem), [npm-config](https://docs.npmjs.com/cli/v12/using-npm/config)
- Faux positifs / réserves : Forks internes légitimes.

## WS-CFG-001 — npm : version < 12, min-release-age absent, allow-git ou allow-remote élargis, strict-allow-scripts désactivé

- Fonction : config-doctor (étape 3)
- Confiance : heuristique
- Implémentée : oui
- État de la source : sourcé
- Sources : [npm-config](https://docs.npmjs.com/cli/v12/using-npm/config), [npm11-config](https://docs.npmjs.com/cli/v11/using-npm/config)
- Faux positifs / réserves : min-release-age est en jours. Version minimale par clé à vérifier.

## WS-CFG-002 — pnpm : minimumReleaseAge, allowBuilds, strictDepBuilds, trustPolicy, blockExoticSubdeps

- Fonction : config-doctor (étape 3)
- Confiance : heuristique
- Implémentée : oui
- État de la source : sourcé
- Sources : [pnpm-resolution](https://pnpm.io/settings/dependency-resolution), [pnpm-build](https://pnpm.io/settings/build)
- Faux positifs / réserves : minimumReleaseAge est en minutes. onlyBuiltDependencies a été retiré en v11.

## WS-CFG-003 — Yarn : npmMinimalAgeGate, enableScripts, enableHardenedMode, enableImmutableInstalls

- Fonction : config-doctor (étape 3)
- Confiance : heuristique
- Implémentée : oui
- État de la source : **à vérifier**
- Sources : [yarnrc](https://yarnpkg.com/configuration/yarnrc)
- Faux positifs / réserves : La page lue documente Yarn 6 en préversion : vérifier pour Yarn 4.

## WS-CFG-004 — Bun : install.minimumReleaseAge, trustedDependencies, --frozen-lockfile

- Fonction : config-doctor (étape 3)
- Confiance : heuristique
- Implémentée : oui
- État de la source : sourcé
- Sources : [bun-install](https://bun.com/docs/pm/cli/install)
- Faux positifs / réserves : minimumReleaseAge est en secondes ; valeur par défaut ambiguë dans la documentation.

## WS-TYP-001 — Nom proche d'un paquet populaire (distance, homoglyphe, portée permutée) et publication récente

- Fonction : typosquat (étape 3)
- Confiance : heuristique
- Implémentée : oui
- État de la source : **à vérifier**
- Sources : aucune pour le moment
- Faux positifs / réserves : Forks et paquets homonymes légitimes.

## WS-CAP-001 — Capacité nouvelle entre N-1 et N (réseau, fichiers, processus, eval, identifiants)

- Fonction : capability-diff (étape 3)
- Confiance : comportement fort
- Implémentée : oui
- État de la source : sourcé
- Sources : [snyk-axios](https://snyk.io/blog/axios-npm-package-compromised-supply-chain-attack-delivers-cross-platform/), [step-chaindrop](https://www.stepsecurity.io/blog/chaindrop-npm-worm)
- Faux positifs / réserves : Nouvelle fonctionnalité annoncée.

## WS-PRE-001 — Commit ajoutant un hook d'agent ou d'éditeur à exécution automatique

- Fonction : pre-commit (étape 3)
- Confiance : comportement fort
- Implémentée : oui
- État de la source : sourcé
- Sources : [claude-hooks](https://code.claude.com/docs/en/hooks), [vscode-tasks](https://code.visualstudio.com/docs/debugtest/tasks), [step-mini](https://www.stepsecurity.io/blog/mini-shai-hulud-is-back-a-self-spreading-supply-chain-attack-hits-the-npm-ecosystem)
- Faux positifs / réserves : Hooks d'équipe volontaires : à inscrire dans la baseline.

## WS-STA-004 — Publication npm ou commit automatisé avec accès aux identifiants

- Fonction : static (étape 4)
- Confiance : comportement fort
- Implémentée : oui
- État de la source : sourcé
- Sources : [aikido-chaindrop](https://www.aikido.dev/blog/keyv-and-friends-compromised-in-npm-supply-chain-attack)
- Faux positifs / réserves : Outils de publication légitimes.

## WS-STA-005 — PowerShell avec -ExecutionPolicy Bypass

- Fonction : static (étape 4)
- Confiance : heuristique
- Implémentée : oui
- État de la source : **à vérifier**
- Sources : aucune pour le moment
- Faux positifs / réserves : Scripts d'installation Windows légitimes.

## WS-CI-002 — pull_request_target qui extrait le code de la PR

- Fonction : ci-hardening (étape 4)
- Confiance : comportement fort
- Implémentée : oui
- État de la source : sourcé
- Sources : [gh-secure-use](https://docs.github.com/en/actions/reference/security/secure-use)
- Faux positifs / réserves : Aucun usage sûr courant.

## WS-CI-003 — Jeton de publication permanent ou publication sans OIDC

- Fonction : ci-hardening (étape 4)
- Confiance : heuristique
- Implémentée : oui
- État de la source : sourcé
- Sources : [npm-trusted](https://docs.npmjs.com/trusted-publishers)
- Faux positifs / réserves : Registres privés sans OIDC.

## WS-GIT-004 — Commit contenant une exécution automatique suspecte, même retirée

- Fonction : git-forensics (étape 4)
- Confiance : comportement fort
- Implémentée : oui
- État de la source : sourcé
- Sources : [step-mini](https://www.stepsecurity.io/blog/mini-shai-hulud-is-back-a-self-spreading-supply-chain-attack-hits-the-npm-ecosystem), [aikido-chaindrop](https://www.aikido.dev/blog/keyv-and-friends-compromised-in-npm-supply-chain-attack)
- Faux positifs / réserves : Exemples de test qui citent ces commandes.

## WS-GIT-005 — Commit non signé d'un auteur qui signe d'habitude

- Fonction : git-forensics (étape 4)
- Confiance : heuristique
- Implémentée : oui
- État de la source : **à vérifier**
- Sources : aucune pour le moment
- Faux positifs / réserves : Signature oubliée ou autre machine.

## WS-PRV-002 — Provenance disparue par rapport aux versions précédentes

- Fonction : provenance (étape 4)
- Confiance : comportement fort
- Implémentée : oui
- État de la source : **à vérifier**
- Sources : [npm-provenance](https://docs.npmjs.com/generating-provenance-statements)
- Faux positifs / réserves : Changement de CI. Champ dist.attestations non décrit dans la documentation lue.

## WS-IOC-003 — Version présente dans le flux, verrouillée ou installée

- Fonction : intel (étape 2)
- Confiance : IOC confirmé
- Implémentée : oui
- État de la source : sourcé
- Sources : [aikido-chaindrop](https://www.aikido.dev/blog/keyv-and-friends-compromised-in-npm-supply-chain-attack), [csa-axios](https://www.csa.gov.sg/alerts-and-advisories/advisories/ad-2026-002/), [safedep-tensorlake](https://safedep.io/blog/tensorlake-npm-compromise-mini-shai-hulud)
- Faux positifs / réserves : Le flux de départ est partiel : son silence ne prouve rien.

## WS-LIF-003 — Dépendance git ou URL distante, ou paquet résolu depuis git

- Fonction : lifecycle (étape 2)
- Confiance : comportement fort
- Implémentée : oui
- État de la source : sourcé
- Sources : [step-mini](https://www.stepsecurity.io/blog/mini-shai-hulud-is-back-a-self-spreading-supply-chain-attack-hits-the-npm-ecosystem), [npm-config](https://docs.npmjs.com/cli/v12/using-npm/config)
- Faux positifs / réserves : Forks internes légitimes.

## WS-LIF-004 — Hook d'installation qui exécute un fichier ou du code en ligne

- Fonction : lifecycle (étape 2)
- Confiance : comportement fort
- Implémentée : oui
- État de la source : sourcé
- Sources : [step-chaindrop](https://www.stepsecurity.io/blog/chaindrop-npm-worm), [snyk-axios](https://snyk.io/blog/axios-npm-package-compromised-supply-chain-attack-delivers-cross-platform/)
- Faux positifs / réserves : esbuild, sharp, node-gyp, puppeteer et les scripts du projet : ramenés à heuristique.

## WS-INV-001 — Lockfile absent, illisible ou incohérent avec le manifeste

- Fonction : inventory (étape 2)
- Confiance : heuristique
- Implémentée : oui
- État de la source : sourcé
- Sources : [step-chaindrop](https://www.stepsecurity.io/blog/chaindrop-npm-worm)
- Faux positifs / réserves : Bibliothèques publiées sans lockfile.

## WS-IOC-001 — Empreinte de chargeur ou de charge connue

- Fonction : intel (étape 2)
- Confiance : IOC confirmé
- Implémentée : oui
- État de la source : sourcé
- Sources : [datadog-chaindrop](https://securitylabs.datadoghq.com/articles/npm-worm-compromises-popular-npm-packages/), [aikido-chaindrop](https://www.aikido.dev/blog/keyv-and-friends-compromised-in-npm-supply-chain-attack), [safedep-tensorlake](https://safedep.io/blog/tensorlake-npm-compromise-mini-shai-hulud), [step-mini](https://www.stepsecurity.io/blog/mini-shai-hulud-is-back-a-self-spreading-supply-chain-attack-hits-the-npm-ecosystem)
- Faux positifs / réserves : Une empreinte ne reconnaît que le fichier exact : une variante passe.

## WS-IOC-002 — Domaine, adresse de contrat ou chaîne de commande connue

- Fonction : intel (étape 2)
- Confiance : IOC confirmé
- Implémentée : oui
- État de la source : sourcé
- Sources : [datadog-chaindrop](https://securitylabs.datadoghq.com/articles/npm-worm-compromises-popular-npm-packages/), [safedep-tensorlake](https://safedep.io/blog/tensorlake-npm-compromise-mini-shai-hulud), [step-mini](https://www.stepsecurity.io/blog/mini-shai-hulud-is-back-a-self-spreading-supply-chain-attack-hits-the-npm-ecosystem), [csa-axios](https://www.csa.gov.sg/alerts-and-advisories/advisories/ad-2026-002/)
- Faux positifs / réserves : Rapports et règles de sécurité qui citent ces indicateurs.

## WS-LIF-001 — Hook preinstall / install / postinstall / prepare ajouté entre deux versions

- Fonction : lifecycle (étape 2)
- Confiance : comportement fort
- Implémentée : oui
- État de la source : sourcé
- Sources : [aikido-chaindrop](https://www.aikido.dev/blog/keyv-and-friends-compromised-in-npm-supply-chain-attack), [snyk-axios](https://snyk.io/blog/axios-npm-package-compromised-supply-chain-attack-delivers-cross-platform/), [step-mini](https://www.stepsecurity.io/blog/mini-shai-hulud-is-back-a-self-spreading-supply-chain-attack-hits-the-npm-ecosystem)
- Faux positifs / réserves : Ajout d'une étape de compilation native.

## WS-LIF-002 — Lanceur téléchargeant le runtime Bun (setup.mjs, setup_bun.js, dossiers bun-dl-*)

- Fonction : lifecycle (étape 2)
- Confiance : comportement fort
- Implémentée : oui
- État de la source : sourcé
- Sources : [step-chaindrop](https://www.stepsecurity.io/blog/chaindrop-npm-worm), [datadog-sh2](https://securitylabs.datadoghq.com/articles/shai-hulud-2.0-npm-worm/), [safedep-tensorlake](https://safedep.io/blog/tensorlake-npm-compromise-mini-shai-hulud)
- Faux positifs / réserves : Outils qui installent Bun volontairement.

## WS-PER-001 — Claude Code : hook SessionStart dans .claude/settings.json (projet et utilisateur)

- Fonction : persistence (étape 2)
- Confiance : heuristique
- Implémentée : oui
- État de la source : sourcé
- Sources : [claude-hooks](https://code.claude.com/docs/en/hooks), [step-mini](https://www.stepsecurity.io/blog/mini-shai-hulud-is-back-a-self-spreading-supply-chain-attack-hits-the-npm-ecosystem), [datadog-chaindrop](https://securitylabs.datadoghq.com/articles/npm-worm-compromises-popular-npm-packages/)
- Faux positifs / réserves : Hooks légitimes. Devient un IOC si la commande vise un script de ver connu.

## WS-PER-002 — VS Code : tâche runOn folderOpen dans .vscode/tasks.json

- Fonction : persistence (étape 2)
- Confiance : heuristique
- Implémentée : oui
- État de la source : sourcé
- Sources : [vscode-tasks](https://code.visualstudio.com/docs/debugtest/tasks), [step-mini](https://www.stepsecurity.io/blog/mini-shai-hulud-is-back-a-self-spreading-supply-chain-attack-hits-the-npm-ecosystem), [datadog-chaindrop](https://securitylabs.datadoghq.com/articles/npm-worm-compromises-popular-npm-packages/)
- Faux positifs / réserves : Tâches de watch volontaires.

## WS-PER-003 — Scripts déposés : .claude/setup.mjs, .claude/math_init.js, .claude/router_runtime.js, .vscode/setup.mjs

- Fonction : persistence (étape 2)
- Confiance : comportement fort
- Implémentée : oui
- État de la source : sourcé
- Sources : [datadog-chaindrop](https://securitylabs.datadoghq.com/articles/npm-worm-compromises-popular-npm-packages/), [step-mini](https://www.stepsecurity.io/blog/mini-shai-hulud-is-back-a-self-spreading-supply-chain-attack-hits-the-npm-ecosystem)
- Faux positifs / réserves : Un setup.mjs maison : confirmer par empreinte ou contenu.

## WS-PER-004 — Surveillant de jeton gh-token-monitor (script, systemd utilisateur, LaunchAgent, tâche Windows)

- Fonction : persistence (étape 2)
- Confiance : IOC confirmé
- Implémentée : oui
- État de la source : sourcé
- Sources : [safedep-tensorlake](https://safedep.io/blog/tensorlake-npm-compromise-mini-shai-hulud), [datadog-chaindrop](https://securitylabs.datadoghq.com/articles/npm-worm-compromises-popular-npm-packages/), [step-mini](https://www.stepsecurity.io/blog/mini-shai-hulud-is-back-a-self-spreading-supply-chain-attack-hits-the-npm-ecosystem)
- Faux positifs / réserves : Aucun connu. Le retirer AVANT toute révocation de jeton.

## WS-PER-005 — Workflow GitHub injecté (secrets exportés en artefact, codeql_analysis.yml contrefait)

- Fonction : persistence (étape 2)
- Confiance : comportement fort
- Implémentée : oui
- État de la source : sourcé
- Sources : [step-chaindrop](https://www.stepsecurity.io/blog/chaindrop-npm-worm), [step-mini](https://www.stepsecurity.io/blog/mini-shai-hulud-is-back-a-self-spreading-supply-chain-attack-hits-the-npm-ecosystem)
- Faux positifs / réserves : Workflows CodeQL légitimes : juger le contenu, pas le nom.

## WS-PER-006 — Gemini CLI : hook SessionStart dans .gemini/settings.json

- Fonction : persistence (étape 2)
- Confiance : heuristique
- Implémentée : oui
- État de la source : **à vérifier**
- Sources : [gemini-hooks](https://geminicli.com/docs/hooks/)
- Faux positifs / réserves : Format confirmé, abus par un ver non confirmé. Gemini CLI remplacé par Antigravity CLI le 18/06/2026.

## WS-PER-007 — Cursor : .cursor/rules/* et .cursor/hooks.json

- Fonction : persistence (étape 2)
- Confiance : heuristique
- Implémentée : oui
- État de la source : **à vérifier**
- Sources : aucune pour le moment
- Faux positifs / réserves : Documentation officielle non lue (redirection vers un autre domaine).

## WS-PER-008 — Persistance générique : hooks git, crontab, fichiers rc du shell, services utilisateur

- Fonction : persistence (étape 2)
- Confiance : heuristique
- Implémentée : oui
- État de la source : **à vérifier**
- Sources : aucune pour le moment
- Faux positifs / réserves : Très fréquents et légitimes : signaler seulement ce qui lance node, bun ou un téléchargement.

## WS-STA-001 — Code obscurci (entropie, tableaux de chaînes encodées) avec accès réseau ou processus

- Fonction : static (étape 4)
- Confiance : heuristique
- Implémentée : oui
- État de la source : sourcé
- Sources : [aikido-chaindrop](https://www.aikido.dev/blog/keyv-and-friends-compromised-in-npm-supply-chain-attack)
- Faux positifs / réserves : Bundles minifiés.

## WS-STA-002 — Lecture d'identifiants (.npmrc, .aws, .ssh, gh) ou de la mémoire d'un runner CI

- Fonction : static (étape 4)
- Confiance : comportement fort
- Implémentée : oui
- État de la source : sourcé
- Sources : [step-chaindrop](https://www.stepsecurity.io/blog/chaindrop-npm-worm), [datadog-sh2](https://securitylabs.datadoghq.com/articles/shai-hulud-2.0-npm-worm/)
- Faux positifs / réserves : SDK cloud et outils de déploiement.

## WS-STA-003 — Contrat blockchain interrogé comme canal de commande (eth_call)

- Fonction : static (étape 4)
- Confiance : comportement fort
- Implémentée : oui
- État de la source : sourcé
- Sources : [datadog-chaindrop](https://securitylabs.datadoghq.com/articles/npm-worm-compromises-popular-npm-packages/), [safedep-tensorlake](https://safedep.io/blog/tensorlake-npm-compromise-mini-shai-hulud)
- Faux positifs / réserves : Bibliothèques Web3.

## WS-GIT-001 — Commit au nom d'un assistant IA modifiant .claude ou .vscode (ex. message chore: update config)

- Fonction : git-forensics (étape 4)
- Confiance : comportement fort
- Implémentée : oui
- État de la source : sourcé
- Sources : [aikido-chaindrop](https://www.aikido.dev/blog/keyv-and-friends-compromised-in-npm-supply-chain-attack), [step-chaindrop](https://www.stepsecurity.io/blog/chaindrop-npm-worm)
- Faux positifs / réserves : Vrais commits d'un assistant IA : comparer le contenu.

## WS-GIT-002 — Branche imitant Dependabot (dependabot/github_actions/format/...)

- Fonction : git-forensics (étape 4)
- Confiance : comportement fort
- Implémentée : oui
- État de la source : sourcé
- Sources : [step-mini](https://www.stepsecurity.io/blog/mini-shai-hulud-is-back-a-self-spreading-supply-chain-attack-hits-the-npm-ecosystem), [safedep-tensorlake](https://safedep.io/blog/tensorlake-npm-compromise-mini-shai-hulud)
- Faux positifs / réserves : Vraies branches Dependabot : vérifier l'auteur et le diff.

## WS-GIT-003 — Même changement poussé sur de nombreuses branches en peu de temps

- Fonction : git-forensics (étape 4)
- Confiance : heuristique
- Implémentée : oui
- État de la source : **à vérifier**
- Sources : aucune pour le moment
- Faux positifs / réserves : Scripts de maintenance et rebase en masse.

## WS-PRV-001 — Rupture de publication (mainteneur, flux, tag git, rafale). Une provenance valide n'innocente pas

- Fonction : provenance (étape 4)
- Confiance : heuristique
- Implémentée : oui
- État de la source : sourcé
- Sources : [npm-provenance](https://docs.npmjs.com/generating-provenance-statements), [step-chaindrop](https://www.stepsecurity.io/blog/chaindrop-npm-worm), [safedep-tensorlake](https://safedep.io/blog/tensorlake-npm-compromise-mini-shai-hulud)
- Faux positifs / réserves : Changement de CI ou de mainteneur annoncé.

## WS-RCH-001 — Atteignabilité estimée du code suspect (un hook d'installation est toujours atteignable)

- Fonction : reachability (étape 4)
- Confiance : heuristique
- Implémentée : oui
- État de la source : **à vérifier**
- Sources : aucune pour le moment
- Faux positifs / réserves : Imports dynamiques : annoncer « incertain ».

## WS-CI-001 — Action non épinglée au SHA, permissions larges, pull_request_target risqué, jeton permanent

- Fonction : ci-hardening (étape 4)
- Confiance : heuristique
- Implémentée : oui
- État de la source : sourcé
- Sources : [gh-secure-use](https://docs.github.com/en/actions/reference/security/secure-use)
- Faux positifs / réserves : Actions internes.

## WS-RUN-001 — Connexion vers un domaine du flux IOC pendant l'installation

- Fonction : ci-runtime (étape 5)
- Confiance : IOC confirmé
- Implémentée : non
- État de la source : sourcé
- Sources : [step-mini](https://www.stepsecurity.io/blog/mini-shai-hulud-is-back-a-self-spreading-supply-chain-attack-hits-the-npm-ecosystem), [datadog-chaindrop](https://securitylabs.datadoghq.com/articles/npm-worm-compromises-popular-npm-packages/)
- Faux positifs / réserves : Bac à sable de recherche.
