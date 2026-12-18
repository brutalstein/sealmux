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

| ID | API host(s) | Documentation | Credential header |
| --- | --- | --- | --- |
| `cerebras` | `api.cerebras.ai` | [Official docs](https://inference-docs.cerebras.ai/) | `Authorization: Bearer <token>` |
| `fireworks` | `api.fireworks.ai` | [Official docs](https://docs.fireworks.ai/) | `Authorization: Bearer <token>` |
| `deepinfra` | `api.deepinfra.com` | [Official docs](https://deepinfra.com/docs) | `Authorization: Bearer <token>` |
| `sambanova` | `api.sambanova.ai` | [Official docs](https://docs.sambanova.ai/) | `Authorization: Bearer <token>` |
| `siliconflow` | `api.siliconflow.com` | [Official docs](https://docs.siliconflow.com/) | `Authorization: Bearer <token>` |
| `voyage` | `api.voyageai.com` | [Official docs](https://docs.voyageai.com/) | `Authorization: Bearer <token>` |
| `jina` | `api.jina.ai` | [Official docs](https://jina.ai/) | `Authorization: Bearer <token>` |
| `assemblyai` | `api.assemblyai.com` | [Official docs](https://www.assemblyai.com/docs) | `Authorization: <token>` |
| `deepgram` | `api.deepgram.com` | [Official docs](https://developers.deepgram.com/) | `Authorization: Token <token>` |
| `ai21` | `api.ai21.com` | [Official docs](https://docs.ai21.com/) | `Authorization: Bearer <token>` |
| `fal` | `fal.run`, `queue.fal.run` | [Official docs](https://fal.ai/docs/api-reference/inference-api) | `Authorization: Key <token>` |
| `runway` | `api.dev.runwayml.com` | [Official docs](https://docs.dev.runwayml.com/) | `Authorization: Bearer <token>` |
| `luma` | `api.lumalabs.ai` | [Official docs](https://docs.lumalabs.ai/) | `Authorization: Bearer <token>` |
| `stability` | `api.stability.ai` | [Official docs](https://platform.stability.ai/docs) | `Authorization: Bearer <token>` |
| `novita` | `api.novita.ai` | [Official docs](https://novita.ai/docs/) | `Authorization: Bearer <token>` |
| `hyperbolic` | `api.hyperbolic.xyz` | [Official docs](https://docs.hyperbolic.xyz/) | `Authorization: Bearer <token>` |
| `featherless` | `api.featherless.ai` | [Official docs](https://featherless.ai/docs) | `Authorization: Bearer <token>` |
| `cartesia` | `api.cartesia.ai` | [Official docs](https://docs.cartesia.ai/) | `X-API-Key: <token>` |
| `gladia` | `api.gladia.io` | [Official docs](https://docs.gladia.io/) | `x-gladia-key: <token>` |
| `revai` | `api.rev.ai` | [Official docs](https://docs.rev.ai/) | `Authorization: Bearer <token>` |
| `heygen` | `api.heygen.com` | [Official docs](https://docs.heygen.com/) | `X-Api-Key: <token>` |
| `synthesia` | `api.synthesia.io` | [Official docs](https://docs.synthesia.io/) | `Authorization: <token>` |
| `hume` | `api.hume.ai` | [Official docs](https://dev.hume.ai/) | `X-Hume-Api-Key: <token>` |
| `langsmith` | `api.smith.langchain.com` | [Official docs](https://docs.langchain.com/langsmith/) | `x-api-key: <token>` |
| `llamacloud` | `api.cloud.llamaindex.ai` | [Official docs](https://developers.llamaindex.ai/) | `Authorization: Bearer <token>` |
| `digitalocean` | `api.digitalocean.com` | [Official docs](https://docs.digitalocean.com/reference/api/) | `Authorization: Bearer <token>` |
| `hetzner` | `api.hetzner.cloud` | [Official docs](https://docs.hetzner.cloud/) | `Authorization: Bearer <token>` |
| `vultr` | `api.vultr.com` | [Official docs](https://www.vultr.com/api/) | `Authorization: Bearer <token>` |
| `render` | `api.render.com` | [Official docs](https://api-docs.render.com/) | `Authorization: Bearer <token>` |
| `railway` | `backboard.railway.com` | [Official docs](https://docs.railway.com/integrations/api) | `Authorization: Bearer <token>` |
| `linode` | `api.linode.com` | [Official docs](https://techdocs.akamai.com/linode-api/reference/api) | `Authorization: Bearer <token>` |
| `scaleway` | `api.scaleway.com` | [Official docs](https://www.scaleway.com/en/developers/api/) | `X-Auth-Token: <token>` |
| `fastly` | `api.fastly.com` | [Official docs](https://www.fastly.com/documentation/reference/api/) | `Fastly-Key: <token>` |
| `bunny` | `api.bunny.net` | [Official docs](https://docs.bunny.net/) | `AccessKey: <token>` |
| `koyeb` | `app.koyeb.com` | [Official docs](https://www.koyeb.com/docs) | `Authorization: Bearer <token>` |
| `heroku` | `api.heroku.com` | [Official docs](https://devcenter.heroku.com/articles/platform-api-reference) | `Authorization: Bearer <token>` |
| `cloudsmith` | `api.cloudsmith.io` | [Official docs](https://help.cloudsmith.io/reference) | `X-Api-Key: <token>` |
| `civo` | `api.civo.com` | [Official docs](https://www.civo.com/api) | `Authorization: Bearer <token>` |
| `ngrok` | `api.ngrok.com` | [Official docs](https://ngrok.com/docs/api/) | `Authorization: Bearer <token>` |
| `terraform_cloud` | `app.terraform.io` | [Official docs](https://developer.hashicorp.com/terraform/cloud-docs/api-docs) | `Authorization: Bearer <token>` |
| `pulumi` | `api.pulumi.com` | [Official docs](https://www.pulumi.com/docs/pulumi-cloud/cloud-rest-api/) | `Authorization: token <token>` |
| `buildkite` | `api.buildkite.com` | [Official docs](https://buildkite.com/docs/apis/rest-api) | `Authorization: Bearer <token>` |
| `circleci` | `circleci.com` | [Official docs](https://circleci.com/docs/api/v2/) | `Circle-Token: <token>` |
| `sonarcloud` | `sonarcloud.io` | [Official docs](https://docs.sonarsource.com/sonarqube-cloud/) | `Authorization: Bearer <token>` |
| `npm` | `registry.npmjs.org` | [Official docs](https://docs.npmjs.com/about-access-tokens) | `Authorization: Bearer <token>` |
| `neon` | `api.neon.tech` | [Official docs](https://neon.com/docs/reference/api-reference) | `Authorization: Bearer <token>` |
| `turso` | `api.turso.tech` | [Official docs](https://docs.turso.tech/api-reference/introduction) | `Authorization: Bearer <token>` |
| `qdrant` | `api.cloud.qdrant.io` | [Official docs](https://qdrant.tech/documentation/cloud-automation/cloud-api/) | `Authorization: apikey <token>` |
| `cockroach_cloud` | `api.cockroachlabs.cloud` | [Official docs](https://www.cockroachlabs.com/docs/cockroachcloud/cloud-api) | `Authorization: Bearer <token>` |
| `convex` | `api.convex.dev` | [Official docs](https://docs.convex.dev/management-api) | `Authorization: Bearer <token>` |
| `upstash_qstash` | `qstash.upstash.io` | [Official docs](https://upstash.com/docs/qstash/overall/getstarted) | `Authorization: Bearer <token>` |
| `astra` | `api.astra.datastax.com` | [Official docs](https://docs.datastax.com/en/astra-db-serverless/api-reference/devops-api.html) | `Authorization: Bearer <token>` |
| `elastic_cloud` | `api.elastic-cloud.com` | [Official docs](https://www.elastic.co/docs/api/doc/cloud/) | `Authorization: ApiKey <token>` |
| `aiven` | `api.aiven.io` | [Official docs](https://api.aiven.io/doc/) | `Authorization: aivenv1 <token>` |
| `baserow` | `api.baserow.io` | [Official docs](https://baserow.io/api-docs) | `Authorization: Token <token>` |
| `firecrawl` | `api.firecrawl.dev` | [Official docs](https://docs.firecrawl.dev/) | `Authorization: Bearer <token>` |
| `apify` | `api.apify.com` | [Official docs](https://docs.apify.com/api/v2) | `Authorization: Bearer <token>` |
| `browserbase` | `api.browserbase.com` | [Official docs](https://docs.browserbase.com/) | `X-BB-API-Key: <token>` |
| `serper` | `google.serper.dev` | [Official docs](https://serper.dev/) | `X-API-KEY: <token>` |
| `bright_data` | `api.brightdata.com` | [Official docs](https://docs.brightdata.com/) | `Authorization: Bearer <token>` |
| `parallel` | `api.parallel.ai` | [Official docs](https://docs.parallel.ai/) | `x-api-key: <token>` |
| `linkup` | `api.linkup.so` | [Official docs](https://docs.linkup.so/) | `Authorization: Bearer <token>` |
| `youcom` | `api.you.com` | [Official docs](https://docs.you.com/) | `X-API-Key: <token>` |
| `coinmarketcap` | `pro-api.coinmarketcap.com` | [Official docs](https://coinmarketcap.com/api/documentation/v1/) | `X-CMC_PRO_API_KEY: <token>` |
| `coingecko` | `pro-api.coingecko.com` | [Official docs](https://docs.coingecko.com/) | `x-cg-pro-api-key: <token>` |
| `finnhub` | `finnhub.io` | [Official docs](https://finnhub.io/docs/api) | `X-Finnhub-Token: <token>` |
| `newsapi` | `newsapi.org` | [Official docs](https://newsapi.org/docs) | `X-Api-Key: <token>` |
| `ipinfo` | `ipinfo.io` | [Official docs](https://ipinfo.io/developers) | `Authorization: Bearer <token>` |
| `paddle` | `api.paddle.com` | [Official docs](https://developer.paddle.com/api-reference/overview) | `Authorization: Bearer <token>` |
| `lemon_squeezy` | `api.lemonsqueezy.com` | [Official docs](https://docs.lemonsqueezy.com/api) | `Authorization: Bearer <token>` |
| `polar` | `api.polar.sh` | [Official docs](https://polar.sh/docs/api-reference) | `Authorization: Bearer <token>` |
| `square` | `connect.squareup.com` | [Official docs](https://developer.squareup.com/reference/square) | `Authorization: Bearer <token>` |
| `mollie` | `api.mollie.com` | [Official docs](https://docs.mollie.com/) | `Authorization: Bearer <token>` |
| `paystack` | `api.paystack.co` | [Official docs](https://paystack.com/docs/api/) | `Authorization: Bearer <token>` |
| `flutterwave` | `api.flutterwave.com` | [Official docs](https://developer.flutterwave.com/) | `Authorization: Bearer <token>` |
| `mercado_pago` | `api.mercadopago.com` | [Official docs](https://www.mercadopago.com/developers/) | `Authorization: Bearer <token>` |
| `wise` | `api.wise.com` | [Official docs](https://docs.wise.com/) | `Authorization: Bearer <token>` |
| `gocardless` | `api.gocardless.com` | [Official docs](https://developer.gocardless.com/api-reference/) | `Authorization: Bearer <token>` |
| `clickup` | `api.clickup.com` | [Official docs](https://developer.clickup.com/docs/authentication) | `Authorization: <token>` |
| `asana` | `app.asana.com` | [Official docs](https://developers.asana.com/docs) | `Authorization: Bearer <token>` |
| `monday` | `api.monday.com` | [Official docs](https://developer.monday.com/api-reference/docs) | `Authorization: <token>` |
| `todoist` | `api.todoist.com` | [Official docs](https://developer.todoist.com/api/v1/) | `Authorization: Bearer <token>` |
| `box` | `api.box.com`, `upload.box.com` | [Official docs](https://developer.box.com/) | `Authorization: Bearer <token>` |
| `calendly` | `api.calendly.com` | [Official docs](https://developer.calendly.com/) | `Authorization: Bearer <token>` |
| `miro` | `api.miro.com` | [Official docs](https://developers.miro.com/) | `Authorization: Bearer <token>` |
| `coda` | `coda.io` | [Official docs](https://coda.io/developers/apis/v1) | `Authorization: Bearer <token>` |
| `typeform` | `api.typeform.com` | [Official docs](https://www.typeform.com/developers/) | `Authorization: Bearer <token>` |
| `surveymonkey` | `api.surveymonkey.com` | [Official docs](https://api.surveymonkey.com/v3/docs) | `Authorization: Bearer <token>` |
| `gitbook` | `api.gitbook.com` | [Official docs](https://gitbook.com/docs/developers/) | `Authorization: Bearer <token>` |
| `intercom` | `api.intercom.io` | [Official docs](https://developers.intercom.com/) | `Authorization: Bearer <token>` |
| `attio` | `api.attio.com` | [Official docs](https://docs.attio.com/) | `Authorization: Bearer <token>` |
| `harvest` | `api.harvestapp.com` | [Official docs](https://help.getharvest.com/api-v2/) | `Authorization: Bearer <token>` |
| `clockify` | `api.clockify.me` | [Official docs](https://docs.clockify.me/) | `X-Api-Key: <token>` |
| `wrike` | `www.wrike.com` | [Official docs](https://developers.wrike.com/) | `Authorization: Bearer <token>` |
| `make` | `eu1.make.com` | [Official docs](https://developers.make.com/api-documentation/authentication/create-authentication-token) | `Authorization: Token <token>` |
| `contentful` | `api.contentful.com` | [Official docs](https://www.contentful.com/developers/docs/references/content-management-api/) | `Authorization: Bearer <token>` |
| `webflow` | `api.webflow.com` | [Official docs](https://developers.webflow.com/) | `Authorization: Bearer <token>` |
| `segment` | `api.segmentapis.com` | [Official docs](https://docs.segmentapis.com/) | `Authorization: Bearer <token>` |
| `x_api` | `api.x.com` | [Official docs](https://docs.x.com/) | `Authorization: Bearer <token>` |
| `brevo` | `api.brevo.com` | [Official docs](https://developers.brevo.com/) | `api-key: <token>` |
| `postmark` | `api.postmarkapp.com` | [Official docs](https://postmarkapp.com/developer) | `X-Postmark-Server-Token: <token>` |
| `mailerlite` | `connect.mailerlite.com` | [Official docs](https://developers.mailerlite.com/) | `Authorization: Bearer <token>` |
| `kit` | `api.kit.com` | [Official docs](https://developers.kit.com/) | `X-Kit-Api-Key: <token>` |
| `loops` | `app.loops.so` | [Official docs](https://loops.so/docs/api-reference/) | `Authorization: Bearer <token>` |
| `customerio` | `api.customer.io` | [Official docs](https://docs.customer.io/integrations/api/) | `Authorization: Bearer <token>` |
| `telnyx` | `api.telnyx.com` | [Official docs](https://developers.telnyx.com/) | `Authorization: Bearer <token>` |
| `knock` | `api.knock.app` | [Official docs](https://docs.knock.app/) | `Authorization: Bearer <token>` |
| `courier` | `api.courier.com` | [Official docs](https://www.courier.com/docs/) | `Authorization: Bearer <token>` |
| `novu` | `api.novu.co` | [Official docs](https://docs.novu.co/) | `Authorization: ApiKey <token>` |
| `snyk` | `api.snyk.io` | [Official docs](https://docs.snyk.io/snyk-api) | `Authorization: token <token>` |
| `virustotal` | `www.virustotal.com` | [Official docs](https://docs.virustotal.com/) | `x-apikey: <token>` |
| `abuseipdb` | `api.abuseipdb.com` | [Official docs](https://docs.abuseipdb.com/) | `Key: <token>` |
| `hibp` | `haveibeenpwned.com` | [Official docs](https://haveibeenpwned.com/API/v3) | `hibp-api-key: <token>` |
| `greynoise` | `api.greynoise.io` | [Official docs](https://docs.greynoise.io/) | `key: <token>` |
| `urlscan` | `urlscan.io` | [Official docs](https://urlscan.io/docs/api/) | `API-Key: <token>` |
| `new_relic` | `api.newrelic.com` | [Official docs](https://docs.newrelic.com/docs/apis/nerdgraph/get-started/introduction-new-relic-nerdgraph/) | `API-Key: <token>` |
| `honeycomb` | `api.honeycomb.io` | [Official docs](https://docs.honeycomb.io/api/) | `X-Honeycomb-Team: <token>` |
| `axiom` | `api.axiom.co` | [Official docs](https://axiom.co/docs/restapi/introduction) | `Authorization: Bearer <token>` |
| `grafana_cloud` | `grafana.com` | [Official docs](https://grafana.com/docs/grafana-cloud/learn-and-build/developer-resources/api-reference/cloud-api/) | `Authorization: Bearer <token>` |
| `rollbar` | `api.rollbar.com` | [Official docs](https://docs.rollbar.com/reference) | `X-Rollbar-Access-Token: <token>` |
| `pagerduty` | `api.pagerduty.com` | [Official docs](https://developer.pagerduty.com/) | `Authorization: Token token=<token>` |
| `statuspage` | `api.statuspage.io` | [Official docs](https://developer.statuspage.io/) | `Authorization: OAuth <token>` |
| `checkly` | `api.checklyhq.com` | [Official docs](https://www.checklyhq.com/docs/api/) | `Authorization: Bearer <token>` |
| `launchdarkly` | `app.launchdarkly.com` | [Official docs](https://launchdarkly.com/docs/api) | `Authorization: <token>` |
| `plausible` | `plausible.io` | [Official docs](https://plausible.io/docs/stats-api) | `Authorization: Bearer <token>` |
| `fathom` | `api.usefathom.com` | [Official docs](https://usefathom.com/api) | `Authorization: Bearer <token>` |
| `unsplash` | `api.unsplash.com` | [Official docs](https://unsplash.com/documentation) | `Authorization: Client-ID <token>` |
| `pexels` | `api.pexels.com` | [Official docs](https://www.pexels.com/api/documentation/) | `Authorization: <token>` |
| `vimeo` | `api.vimeo.com` | [Official docs](https://developer.vimeo.com/api) | `Authorization: Bearer <token>` |
| `shotstack` | `api.shotstack.io` | [Official docs](https://shotstack.io/docs/api/) | `x-api-key: <token>` |
| `creatomate` | `api.creatomate.com` | [Official docs](https://creatomate.com/docs/api/) | `Authorization: Bearer <token>` |
| `bannerbear` | `api.bannerbear.com` | [Official docs](https://developers.bannerbear.com/) | `Authorization: Bearer <token>` |
| `cloudconvert` | `api.cloudconvert.com` | [Official docs](https://cloudconvert.com/api/v2) | `Authorization: Bearer <token>` |
| `pdfco` | `api.pdf.co` | [Official docs](https://developer.pdf.co/) | `x-api-key: <token>` |
| `removebg` | `api.remove.bg` | [Official docs](https://www.remove.bg/api) | `X-Api-Key: <token>` |

## Validation

The registry test checks that every new provider is compiled into the built-in registry, uses explicit valid hostnames, has an environment-variable mapping and a single header injection rule, and that optional verification endpoints use HTTPS GET on an allowlisted host. Run:

```sh
cargo test -p sealmux-policy providers::tests
cargo fmt --all -- --check
```

Live authentication and provider-specific behavior require separately scoped test credentials and are not covered by static checks. No real credentials are included.
