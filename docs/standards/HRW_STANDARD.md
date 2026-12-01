# HRW, High-Reliability Web UI Standard v1.0

Design and build rules for the web interface of every NEW Foresee application. HRW
governs how a new product surface looks, how it is themed, which element layer it is
built on, and how that is proven. Like HRG, HRP, HRC and HRA it is a mandatory rule
set, not a guideline. Rules are marked **(M)** mandatory or **(R)** recommended, with
a written justification needed to deviate.

Scope. HRW applies to a web UI started after 2026-09-30: a new application, a new
admin surface, a new internal tool. It does not apply to the Voltz dashboard in
`src/frontend`, which keeps its own standard at `docs/Frontend/Design-Standards.md`,
nor to the marketing site. Where a rule below repeats one of the dashboard's, that is
deliberate, the two documents are consulted separately and must each stand alone.

Motivating findings (Voltz Deployment Panel, issue 224, 2026-09-30). The first
rebuild of the panel copied the marketing site's palette and its hand-written CSS
classes value for value. The result read as a warm-tinted stock admin table and the
product owner rejected it on sight. The second rebuild, done in one afternoon, kept
every page and flow, replaced the element layer with generated shadcn/ui parts,
moved the palette to a neutral token set with a light and a dark theme, and was
accepted. Two lessons carry into every rule here: a marketing site is a reference for
quality, never a source of values, and the element layer is generated, never
hand-rolled.

Rule numbers below are written as `HRW 3.2` in text and in commit messages.

---

## 1 Direction before build

- **1.1 (M)** A new surface starts from a written brief that names the audience, the
  jobs the surface does, and the product owner who accepts it. The visual direction
  (palette family, density, tone) is chosen with that owner from two or three named
  reference products or screenshots before any component is written. A direction
  inferred from an existing Foresee surface is not a decision, it is a copy.
- **1.2 (M)** No product surface, ours or anyone's, is a source of token values. Copying
  another surface's colour ramp, class names or component CSS is banned. The family
  link between Foresee surfaces is the logo, the typeface (IBM Plex Sans and Mono)
  and the brand blue as the primary action colour. Nothing else is shared.
- **1.3 (M)** Acceptance is the product owner's look at the live or fake-API build in
  both themes. A review, a gate and a screenshot matrix are evidence for that look,
  not a substitute for it. A surface the owner has not looked at is not done.
- **1.4 (R)** The brief records what "good" means for this surface in one line the
  owner wrote. For a tool used for minutes at a time the line is usually about
  scanning state at a glance, for a marketing page it is about one action.

## 2 The stack

- **2.1 (M)** React 18 or later, TypeScript in strict mode, Vite, Tailwind CSS. One
  SPA per application. No CSS-in-JS, no styled-components, no second styling system.
- **2.2 (M)** The element layer is shadcn/ui: Radix primitives styled with Tailwind,
  generated into the repository as source with the shadcn CLI, owned and edited like
  any other file. The parts live under `src/components/primitives/` with shadcn's
  lowercase file names. `components.json` points `ui` at that folder. A component
  library added as a runtime dependency for the elements (MUI, Ant, Chakra, Mantine
  and the like) is banned.
- **2.3 (M)** A hand-rolled element (a button, badge, input, select, dialog, table,
  tabs, menu, drawer, alert, skeleton, tooltip) is banned when a shadcn part covers
  it. The application's own components under `src/components/ui/` compose primitives
  and carry the application's props. They stay thin.
- **2.4 (M)** Edits to a generated primitive are minimal, justified in a comment, and
  listed in the change's report. Restyling happens through the token layer, not by
  rewriting the part.
- **2.5 (M)** Server state goes through TanStack Query. Local UI state stays in React.
  Routing is react-router. Icons are Lucide and nothing else. Fonts are self-hosted
  through fontsource, never a Google Fonts stylesheet link.
- **2.6 (M)** npm runs only inside the project's build container. `package.json` and
  `package-lock.json` change in the same commit.
- **2.7 (R)** Class merging uses `cn` (clsx plus tailwind-merge) from `src/lib/utils.ts`.
  When the project defines its own type scale, tailwind-merge is configured to know
  those class names, or a text size placed next to a text colour is silently dropped.
  Pin that with a test.

## 3 Tokens

- **3.1 (M)** Colour is shadcn's CSS variable set in HSL: `--background`,
  `--foreground`, `--card`, `--card-foreground`, `--popover`, `--popover-foreground`,
  `--primary`, `--primary-foreground`, `--secondary`, `--secondary-foreground`,
  `--muted`, `--muted-foreground`, `--accent`, `--accent-foreground`,
  `--destructive`, `--destructive-foreground`, `--border`, `--input`, `--ring`,
  plus two status pairs of the same shape, `--success` and `--warning`, each with a
  `-foreground`. Tailwind maps them as `hsl(var(--name))` so opacity modifiers work.
- **3.2 (M)** Both theme blocks, `:root` for light and `.dark` for dark, define the
  same set of colour keys. A key present in one block and absent in the other is a
  defect. A test pins the key parity.
- **3.3 (M)** Neutrals are a cool grey scale (shadcn's zinc base). Warm or tinted
  page grounds are banned: the ground is white or near-white in light and near-black
  in dark. `--primary` is the Foresee blue, tuned per theme so that
  `--primary-foreground` holds 4.5:1 on it.
- **3.4 (M)** One `--radius` variable drives the ladder `sm`, `md`, `lg` as shadcn
  derives them, plus `full` for badges. No other radius exists. Tailwind's default
  radius scale is replaced, not extended.
- **3.5 (M)** Type is five steps that replace Tailwind's default sizes: `mini`
  (labels and table heads), `data` (cells, controls, body in dense views), `prose`
  (running text), `title` (section heads), `display` (page titles). Tailwind's
  `text-sm`, `text-base`, `text-lg` and the rest compile to nothing in the project,
  so a stray default size is visible in review.
- **3.6 (M)** No colour value appears outside the two theme blocks: no hex, no `rgb()`,
  no `hsl()` in TSX, in Tailwind arbitrary values or in `style={{ }}`. The two
  permitted exceptions are the `theme-color` metas in `index.html` and logo colours
  declared as variables in `:root`.
- **3.7 (M)** Spacing, duration and easing come from Tailwind's scale. A `style={{ }}`
  block for anything a token covers is banned. If a value is missing, it is added to
  the token layer with a comment saying why, never at the call site.

## 4 Themes

- **4.1 (M)** Every new surface ships a light theme and a dark theme of equal
  completeness. A dark theme that is a partial override, or a light theme that is
  the only tested one, does not meet this rule.
- **4.2 (M)** The theme is the `.dark` class on the root element, with Tailwind's
  `darkMode: ['selector', '.dark']`. Because every colour is a variable, components
  carry no `dark:` utilities of their own. A `dark:` utility in application code is a
  sign the token layer has a gap.
- **4.3 (M)** The default follows the system preference. A three-way control,
  System, Light and Dark, sits in the chrome (the rail footer or the account menu),
  is reachable by keyboard, is labelled with the current choice for screen readers,
  and persists the choice per browser under a namespaced local storage key. The
  page follows a change of the system preference while the choice is System.
- **4.4 (M)** An inline script in `index.html`, before the module script, reads the
  stored choice and sets `.dark` so the first paint is already right. Every storage
  read and write, there and in the application, is wrapped in try and catch, since
  storage can be refused or throw.
- **4.5 (M)** `index.html` declares `<meta name="color-scheme" content="light dark">`
  and one `theme-color` meta per scheme with a `media` query. The logo and any other
  brand mark renders correctly on both grounds.

## 5 Layout and surfaces

- **5.1 (M)** Content sits in bordered `bg-card` surfaces on the `bg-background`
  ground: a table, a form, a list, a log pane each gets one surface. The chrome (a
  left rail on wide screens, a top bar and a drawer below `md`) sits on the ground
  with a hairline border. Surfaces do not nest without a reason a reviewer can read.
- **5.2 (M)** Borders separate, shadows do not. Light mode may carry a faint shadow on
  a card, dark mode carries none. Gradients, glass effects, blurred backdrops (other
  than a dialog scrim), decorative blobs and gradient text are banned.
- **5.3 (M)** The layout works at 390px wide with no horizontal page scroll, at
  1280px with no table scrolling inside its wrapper, and at 200 percent zoom.
  Tables stack into label and value rows below `md`.
- **5.4 (M)** Text never wraps mid-word. Short columns (a region, a state, a
  timestamp) are `whitespace-nowrap`, name columns carry a minimum width, and long
  values such as email addresses and branch names are allowed to wrap. A column
  that is not short is never `nowrap`.
- **5.5 (M)** Hierarchy comes from weight and size, not from more boxes: page title in
  `display` semibold, section heads in `title` semibold, labels in `mini` muted,
  values regular. A page where every value sits at one weight is unfinished.
- **5.6 (R)** Line length for running text stays under 80 characters. Dense data views
  may exceed it in tables, never in running text.

## 6 Elements

- **6.1 (M)** Buttons have exactly five variants, `default` (the primary action, blue),
  `secondary`, `ghost`, `destructive` and `outline`, and the sizes `sm`, default,
  `icon` and `icon-sm`. One primary action per view. A destructive action is
  `destructive` and sits behind a confirmation.
- **6.2 (M)** A control that starts slow work shows it: a `busy` state renders a
  spinner, sets `aria-busy`, disables the control and keeps its label in the DOM. Icon
  buttons dim when busy the same way text buttons do.
- **6.3 (M)** Status is a filled `Badge` with tone variants `ok`, `warn`, `bad` and
  `muted`, radius `full`, `mini` text. The application maps its states to those four
  tones in one place.
- **6.4 (M)** Forms use `Label` plus `Input`, `Select`, `Textarea` from the primitives,
  wrapped by a `Field` that wires the id, the help text and the error through
  `aria-describedby`. A placeholder never stands in for a label. Native checkbox and
  radio inputs are banned, the Radix parts replace them.
- **6.5 (M)** An exclusive choice rendered as a segmented control is a Radix
  `RadioGroup`, never a `ToggleGroup`. A radio group checks on arrow keys, a toggle
  group only moves focus, and a screen reader user who hears "radio" expects the
  former.
- **6.6 (M)** Dialogs are the `Dialog` and `AlertDialog` parts: named, focus
  contained, closed by Escape, and they return focus to the control that opened them,
  including when the opener was rendered from state. A form dialog does not close on
  an outside click. A confirmation places initial focus on the cancel control.
- **6.7 (M)** Every interactive element handles hover, focus, active, disabled and
  busy. Icon-only controls carry an `aria-label`. Every list rendered from data has
  stable keys, never the array index.

## 7 States

- **7.1 (M)** Every view that loads data handles four states: loading, empty, error
  and loaded. A view that handles only the loaded state is unfinished.
- **7.2 (M)** Loading is a skeleton shaped like the content, not a centred spinner.
  Empty state copy says what would be here and how to put something here. Error
  state always offers a retry and names what failed.
- **7.3 (M)** Inline messaging is the `Alert` part in `info`, `warn` and `bad` tones.
  A message about an action the user just took may be a toast, anything that must
  persist is an alert in the page.

## 8 Keyboard, focus and contrast

- **8.1 (M)** One focus rule for the whole application: a `:focus-visible` outline
  from `--ring`, declared once at zero specificity. No component draws its own. The
  ring is never clipped: a container with `overflow-hidden` around a focusable pane
  either drops the clip or the pane uses a negative outline offset.
- **8.2 (M)** Every action is reachable and operable by keyboard, and the tab order
  follows the reading order. Roles and names are what tests query, so a change of
  part that changes a role (see 6.5) is a contract change and is reviewed as one.
- **8.3 (M)** Contrast floors, measured on the shipped values in both themes by the
  token test (11.1): `--foreground` on `--background` and on `--card` 7:1,
  `--muted-foreground` on both 4.5:1, `--primary-foreground` on `--primary` 4.5:1,
  each status foreground on its tint 4.5:1, `--destructive-foreground` on
  `--destructive` 4.5:1, `--border` against `--background` at least 1.25:1 so
  hairlines show.
- **8.4 (R)** `--input` against `--background` reaches 3:1, the non-text floor.
  shadcn's stock value does not, and a project that keeps it records the deviation.
- **8.5 (M)** Text is never absolute black on absolute white in light mode. Links in
  running text are underlined at rest.

## 9 Motion

- **9.1 (M)** Motion answers a person's action. Radix open and close transitions are
  the only entrance and exit motion. Scroll-triggered reveals, staggered fades and
  hover transforms on cards are banned.
- **9.2 (M)** Transitions name their properties. `transition: all` and
  `will-change: all` are banned. `prefers-reduced-motion` is respected.

## 10 Copy

- **10.1 (M)** Sentence case everywhere: headings, buttons, labels, menu items. No
  all-caps labels, no eyebrow text tracked out above headings.
- **10.2 (M)** Terse and factual. Say what happened (`Key revoked`, not `Success`).
  Error messages name the next action. Numbers carry units. No exclamation marks, no
  apologies, no marketing register, no emoji.
- **10.3 (M)** A button says what happens when it is pressed and keeps that name
  through the flow: the button that says `Destroy` produces a state that says
  `destroyed`.

## 11 Tests and gates

- **11.1 (M)** A token test parses both theme blocks from the stylesheet, converts
  HSL to sRGB, asserts the floors in 8.3 for both themes, and asserts key parity
  between the blocks. It runs in the unit suite so a palette change that breaks a
  floor fails the gate.
- **11.2 (M)** A style guard test reads the source tree and fails on: a radius off the
  ladder, a transition without named properties, a Tailwind default type size, a
  hex or `rgb()` or `hsl()` value outside the theme blocks, a `style={{ }}` block, a
  `dark:` utility in application code.
- **11.3 (M)** Component tests query by role and name, never by class. Keyboard
  contracts (Escape, focus return, arrow selection, tab order) are pinned by tests
  on the wrapper components, not left to the primitive's own suite.
- **11.4 (M)** A theme test covers `readTheme`, `applyTheme` and `setTheme` including
  a storage that throws. Mocks are restored in `afterEach`, never inside a test body.
- **11.5 (M)** The gate for a UI change is `tsc --noEmit`, the linter (biome) with
  zero errors, the unit suite, and the production build. A change that touches
  fonts or the stylesheet also runs the build, because type checking does not.
- **11.6 (M)** Before acceptance the surface is exercised on a fake API that can put
  every view into every state, and looked at in both themes at 1440 and 390 wide.

## 12 Process

- **12.1 (M)** Direction (1.1) is decided before the plan. The plan names the
  primitives to generate, the wrappers to write, the pages to move, the tests to
  change, and the commit boundaries. Implementation runs on its own branch or
  worktree, never on the integration branch.
- **12.2 (M)** Every UI change is reviewed by someone other than its author with two
  lenses: React correctness (hooks, dependencies, stale closures, keys, server state
  placement) and accessibility (roles, names, keyboard, focus, contrast). Findings
  are fixed before the gate, not deferred behind it.
- **12.3 (M)** Deviations from this standard are written down where the change is
  recorded, with the reason, so the next person can tell a decision from an
  accident.
- **12.4 (R)** When the owner rejects a look, the rebuild changes the layer that was
  wrong and keeps the rest. A rejected theme is a token change, a rejected element
  set is a primitives change, a rejected flow is a page change. Rebuilding
  everything to fix one layer is how a second rejection happens.

## 13 Banned

The checklist reviewers run. Any item present blocks the change.

- A hand-rolled element a shadcn part covers (2.3)
- A component library added as a runtime dependency for the elements (2.2)
- A colour value outside the two theme blocks (3.6)
- A warm or tinted page ground (3.3)
- A `dark:` utility in application code (4.2)
- A theme block missing a key the other block has (3.2)
- A Tailwind default type size (3.5)
- A radius off the ladder (3.4)
- A `style={{ }}` block for anything a token covers (3.7)
- A gradient, a glass effect, gradient text, a decorative blob (5.2)
- A card inside a card without a written reason (5.1)
- Text wrapping mid-word, or `nowrap` on a long column (5.4)
- A page where every value sits at one weight (5.5)
- A native checkbox or radio (6.4)
- A `ToggleGroup` standing in for an exclusive choice (6.5)
- A dialog without a name, focus containment, Escape or focus return (6.6)
- A busy control that looks unchanged while it runs (6.2)
- An icon-only control without an `aria-label` (6.7)
- A view that handles only the loaded state (7.1)
- A clipped focus ring (8.1)
- Entrance animation or hover transforms (9.1)
- `transition: all` (9.2)
- All-caps labels, exclamation marks, emoji, marketing copy (10.1, 10.2)
- A test that queries by class (11.3)
- A surface the product owner has not looked at in both themes (1.3)

---

## Appendix A, reference implementation

The Voltz Deployment Panel at `src/deploypanel/web` (branch
`design/multi-deployment-224`, commit 9206f1567, 2026-09-30) is the reference for
this standard. The files a new project starts from:

| Concern | File |
|---|---|
| Tailwind mapping, type steps, radius ladder, dark mode selector | `tailwind.config.ts` |
| The two theme blocks, the focus rule, the few global classes | `src/index.css` |
| Pre-paint theme script, colour-scheme and theme-color metas | `index.html` |
| Theme plumbing (`readTheme`, `applyTheme`, `setTheme`) | `src/lib/theme.ts` |
| Class merging aware of the type steps | `src/lib/utils.ts` |
| Generated primitives | `src/components/primitives/` |
| Application wrappers (Button, StatusPill, Field, Dialog, ConfirmDialog, Sheet, Segmented, Banner, Skeleton, PageHeader, AsyncContent, EmptyState, ErrorState) | `src/components/ui/` |
| Chrome with the rail, the drawer and the theme control | `src/components/Layout.tsx` |
| Contrast and key-parity test | `src/tokens.test.ts` |
| Style guard | `src/styleguard.test.ts` |
| Fake API for every state | `tools/fake-api.mjs` |

`components.json` there records the shadcn configuration: style `default`, base
colour `zinc`, CSS variables on, `ui` aliased to `@/components/primitives`, icon
library Lucide.

## Appendix B, what HRW does not decide

- The application's information architecture, page set and flows. Those come from
  the brief and its spec.
- The exact hue of `--primary` beyond "the Foresee blue tuned per theme". The brand
  owner sets it.
- The dashboard in `src/frontend`, which follows `docs/Frontend/Design-Standards.md`.
- The marketing site, which is a reference for quality under 1.1 and nothing more.
