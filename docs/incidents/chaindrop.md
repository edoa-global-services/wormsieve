# Fiche : chaindrop

Générée par `scripts/gen_incidents.py` à partir du flux. La liste est **partielle** : lire les
sources pour la liste complète. Conduite à tenir : `wormsieve response <dossier>`.
Ne pas révoquer le jeton GitHub en premier.

Premier indicateur daté du 2026-08-04.

## Indicateurs

| Id | Type | Valeur | Confiance |
|---|---|---|---|
| IOC-0001 | package | `keyv 6.0.0` | confirmed |
| IOC-0002 | package | `flat-cache 6.1.24` | confirmed |
| IOC-0003 | package | `file-entry-cache 11.1.6` | confirmed |
| IOC-0004 | package | `cacheable-request 13.0.20` | confirmed |
| IOC-0005 | package | `cacheable 2.5.1` | confirmed |
| IOC-0006 | package | `@cacheable/memory 2.2.1` | confirmed |
| IOC-0007 | package | `cache-manager 7.2.10` | confirmed |
| IOC-0008 | package | `@cacheable/node-cache 3.1.2` | confirmed |
| IOC-0009 | package | `@cacheable/utils 2.5.1` | confirmed |
| IOC-0010 | package | `@cacheable/net 2.1.1` | confirmed |
| IOC-0011 | package | `ecto 5.0.1` | confirmed |
| IOC-0012 | package | `@deliveroo/reevent 1.0.1` | confirmed |
| IOC-0013 | package | `@or-sdk/invitations 1.4.8, 1.4.9, 1.4.10` | confirmed |
| IOC-0014 | package | `@picsart/ai-sdk 3.32.2` | confirmed |
| IOC-0015 | package | `@qlik/embed-runtime 1.6.4` | confirmed |
| IOC-0016 | package | `picasso.js 2.11.6` | confirmed |
| IOC-0022 | sha256 | `54dc7ea54a1317cca0e890a2770630cf7fa6c97813e0cb9d2caa93012b350668` | confirmed |
| IOC-0023 | sha256 | `fd3ca4007b225fdf8de7af4345a19179d5efa8c4bb9205f88cda806e5684b1eb` | confirmed |
| IOC-0024 | sha256 | `9fc2570b7cef51c1b8df116d144d11ff4096357be7d2c4c6367cfc2509cf1bcc` | confirmed |
| IOC-0025 | sha256 | `927387d0cfac1118df4b383decc2ea6ba49c9d2f98b47098bcbcba1efc026e1f` | confirmed |
| IOC-0026 | sha256 | `14eb4ce01dd4307759887ff819359b70d7d9ff709ecde039a5abc1aac325b128` | confirmed |
| IOC-0027 | sha256 | `3f3f42d072bd36860ab7bd7fb5e10ac0d22c741c13c89505ccd6ec0ea572eea7` | confirmed |
| IOC-0028 | sha256 | `29ac906c8bd801dfe1cb39596197df49f80fff2270b3e7fbab52278c24e4f1a7` | confirmed |
| IOC-0029 | sha256 | `619c56acf572df75b6004a6fc013c80900316a76099b241d64312da3a44f10b4` | confirmed |
| IOC-0034 | domain | `npm-cache[.]com` | confirmed |
| IOC-0035 | domain | `awqhnjewqjkl[.]icu` | confirmed |
| IOC-0036 | domain | `pypi-get[.]com` | confirmed |
| IOC-0037 | domain | `js-mirror[.]com` | confirmed |
| IOC-0043 | contract | `0xE1f2395ee43e45A1556EC6438a88c31B83493103` | confirmed |
| IOC-0047 | string | `IfYouBlockThisAPIKeyItWillCrashTheLiveProductionServersOfAllThirdPartyClients` | confirmed |

## Sources

- https://osv.dev/vulnerability/MAL-2026-11702
- https://securitylabs.datadoghq.com/articles/npm-worm-compromises-popular-npm-packages/
- https://www.aikido.dev/blog/keyv-and-friends-compromised-in-npm-supply-chain-attack
