# Alisa Home Assistant Adapter

`alisa-ha-adapter` will let a household use Alisa as a voice interface to Home Assistant. It will expose selected Home Assistant entities through a private Yandex Smart Home skill, using the same voice commands across device brands.

The first release focuses on thermostats and room climate. The adapter will work with compatible Home Assistant entities regardless of manufacturer. My first setup uses tado X and SwitchBot.

**Project status** — v1 is specified. [Gitleaks](.github/workflows/secret-scan.yml) scans the repository history for secrets. [CodeQL](.github/workflows/codeql.yml) checks GitHub Actions workflows and will also analyze Go when the first Go files land. The service, container image and application test workflows are still to be built.

## Why this project exists

> My goal is to make our smart home convenient for my family, including the way we use a voice assistant. So far, Alisa has been the best fit for us. You may feel differently about Yandex. This is first and foremost a technical project.

## How it will work

The Go adapter will run in Docker on a dedicated local Proxmox VM. Home Assistant stays private. Yandex receives the configured device descriptions and selected states through the skill. Voice control depends on Yandex's cloud.

Each household chooses which entities to expose, what to call them and which readings to prefer.

### First household setup

- **Heating** — set a target temperature or adjust it by a few degrees.
- **Room readings** — use tado X for temperature and humidity. Fall back to SwitchBot independently for each unavailable reading. Use SwitchBot for CO₂.
- **Updates** — send changes from Home Assistant to Yandex so the family can see them without refreshing the app.

Each writable thermostat requires household-approved temperature limits. The values in the examples are synthetic.

## Keeping household data private

Keep local configuration, credentials, runtime data and backups outside the checkout. Use synthetic data for examples and tests. The CI scan runs after a push, so review staged changes before publishing. If a credential is exposed, revoke it at its issuer. The [revocation procedure](docs/specification.md#revocation-and-dispatch) and [offline recovery procedure](docs/specification.md#offline-recovery) describe the planned adapter controls.

Clean adapter restarts will preserve the household link. After an unclean shutdown, including a power loss, the adapter will require offline recovery and fresh linking. A Home Assistant outage alone will trigger automatic reconnection.

See the [v1 specification](docs/specification.md) and [acceptance tests](docs/acceptance.md). A native Home Assistant integration is a future goal.

[MIT license](LICENSE)
