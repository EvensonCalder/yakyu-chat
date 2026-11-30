# Continuous integration and Web deployment

## Branches

`main` mirrors `upstream/main`. `yakyu` carries the fork's code, documentation,
and workflows.

## Verification

[Yakyu CI](../../../.github/workflows/yakyu-ci.yml) runs on pushes and pull
requests targeting `yakyu` and on manual dispatch. It checks [architecture
contracts](architecture-contracts.md), installs locked dependencies, builds
the OMEMO package, SDK and app, checks workspace types, runs unit and
integration tests, and verifies the packed SDK. It uploads the Web `dist`
artifact after verification.

## Web deployment

A verified push to `yakyu` or a manual dispatch can deploy the same Web
artifact to the self-hosted PWA origin over SSH. Deployment requires the
workflow's SSH configuration. Pull requests run the verification job.

See [release publishing](../release/publishing.md) for downloadable packages.
