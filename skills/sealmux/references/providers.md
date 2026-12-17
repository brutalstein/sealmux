# SealMux Provider Registry (Generated from `recipes/providers/*.yaml`)

> Auto-generated from built-in YAML recipes. Users can extend or override any entry under `~/.sealmux/providers/*.yaml` without recompiling.

| ID | Name | Category | Kind | Narrow Domains / Templates | Create Key URL |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `airtable` | Airtable | productivity | `api_key` | `api.airtable.com` | https://airtable.com/create/tokens |
| `algolia` | Algolia | data | `api_key` | `<app-id>-dsn.algolia.net` | https://dashboard.algolia.com/account/api-keys |
| `anthropic` | Anthropic (Claude) | ai | `api_key` | `api.anthropic.com` | https://console.anthropic.com/settings/keys |
| `atlassian` | Atlassian / Jira / Confluence | productivity | `api_key` | `<site>.atlassian.net` | https://id.atlassian.com/manage-profile/security/api-tokens |
| `aws` | AWS Access Key | cloud | `api_key` | `*.amazonaws.com` | https://console.aws.amazon.com/iam/ |
| `azure_openai` | Azure OpenAI | ai | `api_key` | `<resource>.openai.azure.com` | https://portal.azure.com/#view/Microsoft_Azure_ProjectOxford/CognitiveServicesHub/~/OpenAI |
| `bitbucket` | Bitbucket | code | `api_key` | `api.bitbucket.org` | https://bitbucket.org/account/settings/app-passwords/ |
| `brave_search` | Brave Search | data | `api_key` | `api.search.brave.com` | https://api-dashboard.search.brave.com/app/keys |
| `cloudflare` | Cloudflare | cloud | `api_key` | `api.cloudflare.com` | https://dash.cloudflare.com/profile/api-tokens |
| `cohere` | Cohere | ai | `api_key` | `api.cohere.com` | https://dashboard.cohere.com/api-keys |
| `datadog` | Datadog | cloud | `api_key` | `api.datadoghq.com` | https://app.datadoghq.com/organization-settings/api-keys |
| `deepseek` | DeepSeek | ai | `api_key` | `api.deepseek.com` | https://platform.deepseek.com/api_keys |
| `discord` | Discord | comms | `api_key` | `discord.com` | https://discord.com/developers/applications |
| `dropbox` | Dropbox | productivity | `api_key` | `api.dropboxapi.com`, `content.dropboxapi.com` | https://www.dropbox.com/developers/apps |
| `elevenlabs` | ElevenLabs | ai | `api_key` | `api.elevenlabs.io` | https://elevenlabs.io/app/settings/api-keys |
| `exa` | Exa | data | `api_key` | `api.exa.ai` | https://dashboard.exa.ai/api-keys |
| `figma` | Figma | design | `api_key` | `api.figma.com` | https://www.figma.com/developers/api#access-tokens |
| `firebase` | Firebase | cloud | `api_key` | `firebase.googleapis.com`, `identitytoolkit.googleapis.com`, `fcm.googleapis.com` | https://console.firebase.google.com/ |
| `fly` | Fly.io | cloud | `api_key` | `api.machines.dev` | https://fly.io/user/personal_access_tokens |
| `github` | GitHub | code | `api_key` | `api.github.com` | https://github.com/settings/tokens |
| `gitlab` | GitLab | code | `api_key` | `gitlab.com` | https://gitlab.com/-/user_settings/personal_access_tokens |
| `google` | Google / Gemini | ai | `api_key` | `*.googleapis.com` | https://aistudio.google.com/apikey |
| `google_apis` | Google APIs (OAuth) | productivity | `oauth2` | `gmail.googleapis.com`, `www.googleapis.com`, `oauth2.googleapis.com` | https://console.cloud.google.com/apis/credentials |
| `google_business` | Google Business Profile | productivity | `oauth2` | `mybusinessbusinessinformation.googleapis.com`, `mybusinessaccountmanagement.googleapis.com`, `oauth2.googleapis.com` | https://console.cloud.google.com/apis/credentials |
| `groq` | Groq | ai | `api_key` | `api.groq.com` | https://console.groq.com/keys |
| `hubspot` | HubSpot | productivity | `api_key` | `api.hubapi.com` | https://developers.hubspot.com/docs/api/private-apps |
| `huggingface` | Hugging Face | ai | `api_key` | `huggingface.co`, `*.huggingface.co` | https://huggingface.co/settings/tokens |
| `linear` | Linear | productivity | `api_key` | `api.linear.app` | https://linear.app/settings/api |
| `mailgun` | Mailgun | comms | `api_key` | `api.mailgun.net`, `api.eu.mailgun.net` | https://app.mailgun.com/settings/api_security |
| `microsoft` | Microsoft Graph / Entra ID | productivity | `oauth2` | `graph.microsoft.com` | https://portal.azure.com/#view/Microsoft_AAD_RegisteredApps/ApplicationsListBlade |
| `mistral` | Mistral AI | ai | `api_key` | `api.mistral.ai` | https://console.mistral.ai/api-keys/ |
| `netlify` | Netlify | cloud | `api_key` | `api.netlify.com` | https://app.netlify.com/user/applications |
| `notion` | Notion | productivity | `api_key` | `api.notion.com` | https://www.notion.so/profile/integrations |
| `openai` | OpenAI | ai | `api_key` | `api.openai.com` | https://platform.openai.com/api-keys |
| `openrouter` | OpenRouter | ai | `api_key` | `openrouter.ai` | https://openrouter.ai/keys |
| `paypal` | PayPal | payments | `api_key` | `api-m.paypal.com`, `api-m.sandbox.paypal.com` | https://developer.paypal.com/dashboard/applications |
| `perplexity` | Perplexity | ai | `api_key` | `api.perplexity.ai` | https://www.perplexity.ai/settings/api |
| `pinecone` | Pinecone | data | `api_key` | `<index>-<project>.svc.<environment>.pinecone.io` | https://app.pinecone.io/ |
| `posthog` | PostHog | data | `api_key` | `app.posthog.com` | https://us.posthog.com/settings/user-api-keys |
| `replicate` | Replicate | ai | `api_key` | `api.replicate.com` | https://replicate.com/account/api-tokens |
| `resend` | Resend | comms | `api_key` | `api.resend.com` | https://resend.com/api-keys |
| `sendgrid` | SendGrid | comms | `api_key` | `api.sendgrid.com` | https://app.sendgrid.com/settings/api_keys |
| `sentry` | Sentry | cloud | `api_key` | `sentry.io` | https://sentry.io/settings/account/api/auth-tokens/ |
| `shopify` | Shopify | payments | `api_key` | `<shop>.myshopify.com` | https://shopify.dev/docs/apps/build/authentication |
| `slack` | Slack | comms | `api_key` | `slack.com`, `*.slack.com` | https://api.slack.com/apps |
| `stripe` | Stripe | payments | `api_key` | `api.stripe.com` | https://dashboard.stripe.com/apikeys |
| `supabase` | Supabase | data | `api_key` | `<project>.supabase.co` | https://supabase.com/dashboard/account/tokens |
| `tavily` | Tavily | data | `api_key` | `api.tavily.com` | https://app.tavily.com/home |
| `telegram` | Telegram Bot API | comms | `api_key` | `api.telegram.org` | https://core.telegram.org/bots#how-do-i-create-a-bot |
| `together` | Together AI | ai | `api_key` | `api.together.xyz` | https://api.together.xyz/settings/api-keys |
| `twilio` | Twilio | comms | `api_key` | `api.twilio.com` | https://console.twilio.com/ |
| `vercel` | Vercel | cloud | `api_key` | `api.vercel.com` | https://vercel.com/account/tokens |
| `xai` | xAI (Grok) | ai | `api_key` | `api.x.ai` | https://console.x.ai/ |
