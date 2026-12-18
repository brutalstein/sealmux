# Built-in provider expansion

## Registry v2

The bundled catalog grew from 53 entries on the original `main` to 188 in the first expansion and 364 in registry v2. The current catalog covers 280 fully supported and 70 partially supported providers and documents 14 unsupported integrations. It has 422 distinct exact hostnames, 26 distinct host templates, and 49 configured verification endpoints. Compared with the 188-entry milestone, it adds 236 new exact hostnames and 21 new templates. The [generated catalog](../skills/sealmux/references/providers.md) derives all category totals and per-provider support levels from the registry.

Bundled recipes load in deterministic order and CI checks schema validity, normalized name collisions, overlapping environment-variable mappings, and a floor of 350 entries marked full or partial. Local recipes can extend the catalog. An AI-staged recipe remains outside the active registry until a human reviews the exact proposal in their terminal. Enrollment is separate and stores the user-approved hosts and explicit header constraints on the credential.

The previous expansion included a header-based Telegram Bot API recipe and broad AWS defaults. Telegram's token-in-path scheme and AWS SigV4 signing are now marked unsupported. The revised registry encodes HTTP Basic username and password bundles explicitly, including recipes that use the key as a username with an empty password. Tenant-specific recipes resolve concrete hostnames for services such as Supabase, Shopify, Azure OpenAI and Pinecone.

Evidence levels reflect the recipe sources. The catalog has 189 entries marked `documented`, 44 marked `experimental`, and 131 marked `unreviewed`. These counts include provenance recorded by earlier contributions. Live vendor authentication requires a separately authorized credential. The current suite validates schemas, policy and mocked flows.

See [Extending SealMux](EXTENDING.md) for provider proposals, domain templates and local overrides. Unsupported records and their limitations are available through `sealmux providers show <id> --json`.

## First expansion to 188 providers

Adds 135 header-authenticated provider specs to the existing 53, for 188 total built-in specs. Original OAuth and web-healer recipes are unchanged.

## Design boundaries

- Exact HTTPS API hosts only. No new wildcards, query-token, body-token or path-token injection rules.
- Explicit environment-variable names; undocumented key-format regexes are omitted to avoid misidentification. Select a provider by ID even if the key is not auto-detected.
- These are static API-key or pre-issued access-token recipes, not managed OAuth flows. Scope and expiry depend on the service. Never grant broader permission merely to make verification pass.
- Optional GET verification uses read-only endpoints on allowlisted hosts. Live credential testing has not been performed; a successful check does not guarantee other permissions.
- Non-secret required headers and regional/tenant restrictions are noted where applicable. Use a separate credential locked to the exact official host for alternative regions, tenants and sandbox environments.
- Documentation links are starting points, not runtime allowlists. Confirm the current vendor authentication requirements and test with least-privilege credentials before production deployment.

## Catalog

The table that stood here repeated the recipes by hand and drifted from them. Read the current data from its source instead:

- [Generated catalog](../skills/sealmux/references/providers.md): every provider with category and support level.
- `sealmux providers show <id> --json`: exact hosts, credential header, documentation links and evidence level.

## Validation

The registry test checks that every new provider is compiled into the built-in registry, uses explicit valid hostnames, has an environment-variable mapping and a single header injection rule, and that optional verification endpoints use HTTPS GET on an allowlisted host. Run:

```sh
cargo test -p sealmux-policy providers::tests
cargo fmt --all -- --check
```

Live authentication and provider-specific behavior require separately scoped test credentials and are not covered by static checks. No real credentials are included.
