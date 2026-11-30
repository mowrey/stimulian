# river-rescue-registry (example client repo)

A minimal, made-up client delivery used to run the Stimuli Network verifier
end to end from one clone of `stimulian`. It stands in for
`example-client/river-rescue-registry`, the repo named by
`examples/river-rescue-m1.json`.

Milestone 1: the equipment and watercraft data model (`src/schema.sql`) and an
inventory API (`src/routes.ts`) with tests (`test/routes.test.ts`).

```bash
npm test   # node --test, no dependencies
```

See `../README.md` for the verifier loop.
