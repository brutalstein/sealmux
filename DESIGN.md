# Design System: SealMux Control Center

## 1. Visual Theme & Atmosphere

A **Tactical Cryptographic Control Room** built for local security operators managing live AI agent capability tokens, Domain-Lock rules, and persistent authentication sessions.
- **Density:** `8/10` (Cockpit-Dense — scannable instrument bays, monospace tabular metrics, bordered key-value telemetry).
- **Variance:** `6/10` (Offset-Asymmetric — anchored sticky left navigation rack paired with hierarchical console surfaces and split status panels).
- **Motion:** `5/10` (Restrained Tactile Physics — crisp `-1px`/`+1px` press feedback, live status LED pulse on active/healing/alarm states, smooth skeleton shimmer loaders, honoring `prefers-reduced-motion`).

The atmosphere draws inspiration from hardware cryptographic modules (HSMs), avionics telemetry consoles, and armored switchboards: recessed bay surfaces (`#111318`) hold raw identifiers, paths, and endpoints; raised machined panels (`#171A20`) frame operator controls with faint `1px` top specular highlights and crisp structural hairlines (`#282D36`).

---

## 2. Color Palette & Roles

| Token Name | Hex / Value | Functional Role |
| :--- | :--- | :--- |
| **Vault Obsidian** | `#0F1115` | Primary background canvas (never pure `#000000`) |
| **Machined Panel** | `#171A20` | Raised container fill for consoles, tables, and agent cards |
| **Elevated Slate** | `#1E232B` | Interactive surface hover fill and secondary button backing |
| **Recessed Bay** | `#111318` | Inset telemetry wells, code snippets, inputs, and path readouts |
| **Structural Hairline** | `#282D36` / `#3A414E` | Crisp `1px` architectural borders separating bays & consoles |
| **Crisp Ink** | `#EEF1F6` | High-contrast primary headings and numeric telemetry |
| **Muted Steel** | `#9AA3B2` / `#8C96A8` | Secondary descriptions, labels, and field hints (WCAG AA compliant) |
| **Signal Amber** *(Single Primary Accent)* | `#E5A93C` / `#F0B94F` | Primary action CTAs, active nav bar indicator, focus rings, key crests |
| **Signal Emerald** *(Semantic Healthy)* | `#34C38F` | Unlocked vault, valid SHA-256 chain, healthy TTL, connected agent LED |
| **Cutoff Crimson** *(Semantic Emergency)* | `#EF4444` / `#B91C1C` | Emergency Kill-Switch alarm, `DENY` audit events, destructive confirmations |

*Constraint:* Maximum 1 primary accent (`Signal Amber`), zero purple/neon gradients, zero pure black (`#000000`).

---

## 3. Typography Rules

- **Display & UI Sans:** `"Geist", "Satoshi", "Plus Jakarta Sans", "Segoe UI Variable", "Segoe UI", system-ui, sans-serif` — Tight tracking (`-0.02em`) on console headings; clear weight contrast (`600` headings vs `400` guidance); relaxed body measure capped at `65ch`.
- **Technical Monospace:** `"Geist Mono", "JetBrains Mono", "Cascadia Code", "SFMono-Regular", Consolas, monospace` — Enforced with `font-variant-numeric: tabular-nums` for handles, SHA-256 hashes, sequence numbers (`#seq`), endpoints, ports, and live `1s` TTL countdowns.
- **Banned:** `Inter`, generic classic serif fonts (`Georgia`, `Times New Roman`, `Garamond`), and uncalibrated all-caps decorative eyebrows.

---

## 4. Component Stylings

- **Buttons:** Tactile push physics (`active:translate-y-[1px]`), crisp `1px` hairline borders, zero neon box-shadow glows. Primary CTAs use solid `Signal Amber` fill with `Recessed Bay` ink for high contrast; emergency cutoffs use `Cutoff Crimson`.
- **Consoles & Cards:** Used selectively to group distinct operator domains; machined top specular highlight (`inset 0 1px 0 rgba(255,255,255,0.04)`) replaces heavy drop shadows. High-density telemetry inside cards uses `1px` structural dividers and recessed bays.
- **Inputs & Forms:** Labels always sit explicitly above inputs; helper text or domain validation feedback aligns cleanly below; focus state rings in `Signal Amber`. Secret inputs enforce `type="password"` + `autoComplete="off"`.
- **Loaders & Empty States:** Matching-shape skeletal shimmer blocks (`animate-pulse`) during async loads rather than bare text or spinners; composed, action-oriented empty states guiding the operator to the next workflow step.
- **Modals & Dialogs:** High-contrast translucent backdrop (`backdrop-blur-xs`) framing keyboard-trapped accessible dialogs with explicit focus restoration.

---

## 5. Layout Principles

- `min-h-[100dvh]` root shell over a subtle `24px` technical coordinate grid (`rgba(255,255,255,0.022)`).
- Asymmetric desktop split (`272px` sticky control rack on left + `max-w-7xl` workspace on right) collapsing cleanly to single column below `1024px` and stacked mobile cards below `768px`, ensuring zero horizontal scroll across `320px`–`1920px`.
- Visual ratios (connected agents bar, healthy sessions ratio, TTL progress bar) convey system proportion at a glance alongside exact tabular counts.

---

## 6. Motion & Micro-Interactions

- Tactile press displacement (`translateY(1px)`) on interactive triggers.
- Subtle live status LED ping/pulse strictly on live operational indicators (`STANDBY` / `ENGAGED` Kill-Switch, active `healing` self-healer state, `chain_valid` verification).
- Strict global `prefers-reduced-motion` override collapsing animations cleanly for accessibility.

---

## 7. Anti-Patterns (Strictly Banned)

- No decorative emojis anywhere in UI chrome.
- No `Inter` font or generic serif fonts.
- No pure black (`#000000`), purple neon glows, or AI gradient-wash cards.
- No fabricated metrics or placeholder numbers; every telemetry value maps directly to `/api/v1/*` daemon state.
- No `h-screen` layout jumps; use `min-h-[100dvh]` cleanly.
