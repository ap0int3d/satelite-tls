# @satelite/tls

The module's side of the encrypted link between a [SATeLite](https://github.com/ap0int3d/satelite) module backend and the core (module integration contract 2.2, §3.6): the backend makes its key in memory, asks the core for a certificate, checks the proof the core sends back, serves and calls the core over TLS, and renews its certificate by itself at half its life. Framework-free. It does not deal with the database connection's encryption.

See `docs/module-integration-contract.md` in the main repository for what the contract requires.

This repository mirrors `packages/tls` from the main `satelite` monorepo, which remains the source of truth during active development. Consume it from another repository as a git dependency:

```json
{
  "dependencies": {
    "@satelite/tls": "github:ap0int3d/satelite-tls#<tag-or-commit>"
  }
}
```

`@satelite/tls/testing` holds a stand-in core that issues certificates, for a module's own tests.

## Build and test

```
npm install
npm run build
npm test
```

## License

Apache 2.0 — see [LICENSE](LICENSE).
