# Database tables

The system has 37 tables, all in the `app` schema (as of migration 0016). This page says what each one is for.
In Supabase's Table Editor, choose `app` in the schema list to see them.

**Units:** money is in poisha (100 poisha = ৳1). Credits are in millicredits, `_mc` (1,000 = 1 credit).

## How they fit together

1. A person signs in. They become a **user** with a personal **workspace**, which owns their **wallet**.
2. They get credits from the free daily allowance, a **subscription** to a plan, or a **top-up**.
3. They send a chat message. The system checks their plan and puts a **hold** on enough credits.
4. The AI model replies. The real cost is taken from the wallet, and the rest of the hold is released.
5. The **ledger** records every credit movement, and **usage events** record what was used and what it cost us.

## Users and sign-in (7)

| Table | Business purpose |
|---|---|
| `users` | Every customer: name, email or phone, language, and account status (active, restricted, suspended, deleted). |
| `user_passwords` | The password of each user who has set one, stored only as a one-way hash. Users who sign in with codes have no row. |
| `user_identities` | The Google and Facebook accounts that sign in to a user, by the ID that Google or Facebook gives them. |
| `sessions` | Who is signed in and where. Lets a sign-in be renewed, expire or be revoked. |
| `devices` | A user's registered Android and iOS devices, for push notifications. |
| `workspaces` | The account that owns chats, credits, payments and subscriptions. Each user gets a personal one; team workspaces are allowed for but not created yet. |
| `workspace_members` | Who belongs to a workspace, and their role. Today it holds only the owner of each personal workspace. |

## Chat (4)

| Table | Business purpose |
|---|---|
| `conversations` | A user's chats: title, chosen model and category, pinned or archived. |
| `messages` | Every question and reply, with its status, tokens and the credits charged. |
| `generations` | Each time an AI model is asked for a reply: which model, how it ended, and how long it took. |
| `generation_events` | A short-lived copy of a reply while it streams, so a user who loses connection can continue where they left off. |

## AI models and providers (5)

| Table | Business purpose |
|---|---|
| `providers` | The companies that run the models (such as OpenRouter and Hugging Face), with their address and encrypted API key. |
| `models` | The models offered to customers: name, tier (lite, standard, frontier), what they can do, limits and settings. |
| `model_prices` | What customers pay in credits for each model, and what it costs us. Keeps the price history. |
| `modality_defaults` | The model preselected for text, image and video when the user hasn't chosen one. |
| `prompt_categories` | Built-in instructions per audience, such as students, job seekers and small businesses. |

## Credits and usage (5)

| Table | Business purpose |
|---|---|
| `credit_wallets` | Each workspace's current credit balance, and how much of it is on hold. |
| `credit_grants` | Each batch of credits received (daily, plan, promo, top-up or adjustment), what is left of it, and when it expires. |
| `credit_holds` | Credits reserved while a reply is being made, so nobody spends more than they have. |
| `credit_ledger` | The statement: every credit added, spent, refunded, expired or adjusted, with the balance after it. |
| `usage_events` | What each request used: model, tokens, credits, our cost and speed. Feeds usage summaries and admin reports. Split by month. |

## Plans and payments (5)

| Table | Business purpose |
|---|---|
| `plans` | The plans on sale (Bronze, Silver, Gold): price, monthly credits, and what each one unlocks. |
| `products` | The credit top-up packs on sale. |
| `subscriptions` | Which plan a workspace is on, its current period, and whether it will be cancelled. Only one can be live at a time. |
| `payment_intents` | Every attempt to pay for a top-up or a plan: amount, gateway, status and any refund. Minimum ৳5. |
| `payment_events` | The messages received from payment gateways, kept as evidence and so that none is processed twice. |

## Admin console (4)

| Table | Business purpose |
|---|---|
| `admin_users` | Staff who can use the console: their roles (support, finance, trust and safety, catalog, superadmin), password hash, authenticator, and how long their invitation lasts. |
| `admin_sessions` | Which staff members are signed in, and from where. |
| `admin_approvals` | Sensitive actions that a second admin must approve. Nobody can approve their own request. |
| `audit_logs` | A permanent record of who did what in the console. Entries can't be changed or deleted. |

## Settings and costs (4)

| Table | Business purpose |
|---|---|
| `app_settings` | Settings that staff can change without a release, such as maintenance mode and the minimum app version. |
| `feature_flags` | Switches that turn features on or off, such as image and video. |
| `fx_rates` | The daily dollar-to-taka rate and provider fee, used to work out real costs. |
| `infra_costs` | Monthly hosting cost in taka, used in cost reports. |

## Temporary data (3)

| Table | Business purpose |
|---|---|
| `ephemeral` | Short-lived data: sign-in codes, rate limits and similar. Rows expire by themselves. |
| `ephemeral_slots` | How many replies a user has running at once, to enforce their plan's limit. |
| `idempotency_keys` | Meant to stop a repeated request from being processed twice. **No code uses it at the moment.** |

## Also in the database

- `usage_events` and `audit_logs` are stored in parts (partitions), so you may see extra tables with those names plus a suffix.
- `public.app_goose_db_version` records which migrations have run.

Update this page when a migration adds, changes or removes a table.
