# HRW, High-Reliability Web UI Standard v1.0

Design and build rules for Outrider's web interface. HRW governs how a product surface
looks, how it is themed, which element layer it is built on, and how that is proven.
Like HRG, HRP and HRA it is a mandatory rule set, not a guideline. Rules are marked
**(M)** mandatory or **(R)** recommended, with a written justification needed to
deviate.

Scope. HRW applies to every surface of Outrider's web UI in `src/web`: its pages, its
settings and any tool it grows. Outrider's owner chose the look this standard writes
down as the product's direction (1.1), the Voltz dashboard's design language, so the
palette, type, radius and surface rules below are that decision in writing.

Motivating findings (2026-09-30). This standard grew out of the rebuild of a private
admin panel (Appendix A). The first build copied a marketing site's palette and its
hand-written CSS classes value for value. The result read as a warm-tinted stock admin
table and the product owner rejected it on sight. The second build, done in one
afternoon, kept every page and flow, replaced the element layer with generated shadcn
parts, moved the palette to a neutral token set with a light and a dark theme, and was
accepted. Two lessons carry into every rule here: a marketing site is a reference for
quality, never a source of values, and the element layer is generated, never
hand-rolled.

A second rejection (2026-12-03) came after Outrider's pages were built on shadcn's stock
zinc theme and parts: every section a bordered box, saturated round pills, mono mixed
into sans rows and meta strings joined by middle dots. The owner compared them with the
Voltz dashboard and chose its design language, which 1.1 names. The rebuild changed the
tokens, the parts and the shell and kept every page flow (12.4).

Rule numbers below are written as `HRW 3.2` in text and in commit messages.

---

## 1 Direction before build

- **1.1 (M)** A new surface starts from a written brief that names the audience, the
  jobs the surface does, and the product owner who accepts it. The visual direction
  (palette family, density, tone) is chosen with that owner from two or three named
  reference products or screenshots before any component is written. A direction
  inferred from an existing surface is not a decision, it is a copy. Inside Outrider
  the direction is already chosen: the Voltz dashboard, the owner's own product, as
  its shell wears it (Appendix A). Its palette, type scale, radius steps, surfaces,
  buttons, chips, tables and shell are Outrider's, and where its design standard
  decides how something looks, that decision binds here and this standard is amended
  to match. A new surface's brief names the audience, the jobs and the owner, and
  inherits the look.
- **1.2 (M)** The Voltz dashboard is the one product surface that is a source of token
  values. It is the owner's own product, so its design rules, its token values and its
  component CSS may be reused, ported to this stack (section 2) rather than copied as
  code. Copying any other product's colour ramp, class names or component CSS is
  banned. Outrider's own marks are its name, its logo and its icon. Its typeface is IBM
  Plex Sans and Mono, with the stylistic sets the Voltz dashboard turns on, and its
  primary action colour is blue (3.3). No other product's name, wordmark or logo
  appears in the UI, the Voltz dashboard's included.
- **1.3 (M)** Acceptance is the product owner's look at the live or fake-API build in
  both themes. A review, a gate and a screenshot matrix are evidence for that look,
  not a substitute for it. A surface the owner has not looked at is not done.
- **1.4 (R)** The brief records what "good" means for this surface in one line the
  owner wrote. For a tool used for minutes at a time the line is usually about
  scanning state at a glance, for a marketing page it is about one action.

## 2 The stack

- **2.1 (M)** Solid 2, TypeScript in strict mode, Vite with `@solidjs/vite-plugin`,
  Tailwind CSS v4. The DOM runtime is `@solidjs/web`, since Solid 2 has no
  `solid-js/web`: `render` and the JSX types are imported from it, and `tsconfig.json`
  sets it as `jsxImportSource`. One SPA, in `src/web`. No CSS-in-JS
  (solid-styled-components and the like), no second styling system.
- **2.2 (M)** The element layer is solid-ui (github.com/stefan-karger/solid-ui), the
  Solid port of shadcn/ui: parts built on UI SDK's headless primitives
  (`@ui-sdk/solid`) and styled with Tailwind, generated into the repository as source
  with `solidui-cli`, owned and edited like any other file. The parts live under
  `src/web/src/components/primitives/` with the port's lowercase file names.
  `components.json` points `ui` at that folder. If `solidui-cli` does not work, the
  implementer stops and asks the owner. Changing the element layer, to the owner's
  named fallback (shadcn-solid, on Kobalte, which targets Solid 1) or to anything else,
  and moving off Solid 2 are the owner's decisions, never a deviation recorded under
  12.3. A component library added as a runtime dependency for the elements (SUID,
  Hope UI and the like) is banned.
- **2.3 (M)** A hand-rolled element (a button, badge, input, select, dialog, table,
  tabs, menu, drawer, alert, skeleton, tooltip) is banned when a generated part covers
  it. The application's own components under `src/web/src/components/ui/` compose
  primitives and carry the application's props. They stay thin.
- **2.4 (M)** Edits to a generated primitive are minimal, justified in a comment, and
  listed in the change's report. Restyling happens through the token layer, not by
  rewriting the part.
- **2.5 (M)** Server state goes through TanStack Solid Query (`@tanstack/solid-query`).
  Local UI state lives in Solid signals and stores. The two never mix (6.12). Routing
  is `@solidjs/router`. Icons are Lucide, through `@lucide/solid`, and nothing else.
  Fonts are self-hosted through fontsource, never a Google Fonts stylesheet link.
- **2.6 (M)** npm runs only inside the project's build container. `package.json` and
  `package-lock.json` change in the same commit.
- **2.7 (R)** Class merging uses `cn` (clsx plus tailwind-merge) from
  `src/web/src/lib/utils.ts`, where the port's CLI writes it. When the project defines
  its own type scale, tailwind-merge is configured to know those class names, or a
  text size placed next to a text colour is silently dropped. Pin that with a test.

## 3 Tokens

- **3.1 (M)** Colour is shadcn's CSS variable set in HSL: `--background`,
  `--foreground`, `--card`, `--card-foreground`, `--popover`, `--popover-foreground`,
  `--primary`, `--primary-foreground`, `--secondary`, `--secondary-foreground`,
  `--muted`, `--muted-foreground`, `--accent`, `--accent-foreground`,
  `--destructive`, `--destructive-foreground`, `--border`, `--input`, `--ring`,
  plus `--boundary`, a control's edge (8.4), and two status tones of destructive's
  shape, `--success` and `--warning`, each with a `-foreground`. A tone is text, icon
  and edge on the ground and the fill of a tint (`bg-success/10`), and its
  `-foreground` is text on the solid tone. These are the Voltz panel palette's names
  and values. Tailwind maps each one in an `@theme inline` block as
  `--color-<name>: hsl(var(--<name>))`, so every colour utility and opacity modifier
  works.
- **3.2 (M)** Both theme blocks, `:root` for light and `.dark` for dark, define the
  same set of colour keys. A key present in one block and absent in the other is a
  defect. A test pins the key parity.
- **3.3 (M)** Neutrals are a cool grey scale (zinc, as the Voltz panel palette's are).
  Warm or tinted page grounds are banned. In light the ground and the card are both
  white, and the card's hairline is its edge. In dark the ground is near-black and the
  card a step above it. `--primary` is blue, darkened in light so white text holds
  4.5:1 on it and lifted in dark, where dark text sits on it.
- **3.4 (M)** The radius ladder is the Voltz dashboard's, and a radius steps with the
  size of the thing: `chip` 4px (chips, tags, checkboxes, skeletons), `md` 6px (small
  controls: a `sm` button, an icon button, a segment), `lg` 8px (buttons, fields, nav
  entries, choice cards), `card` 14px (cards, alerts, dialogs, a table row's card below
  md), plus `full` for the radio and dots. No other radius exists. Tailwind's default
  radius scale is replaced, not extended: the `@theme` block clears it with
  `--radius-*: initial` and then declares the four steps. `rounded-full` is built into
  Tailwind and needs no variable.
- **3.5 (M)** Type is the Voltz dashboard's five steps, which replace Tailwind's
  default sizes, each with its own leading and tracking so a size is chosen by role:
  `mini` 11/16px (table heads, chips, a row's secondary facts), `data` 13/20px (cells,
  rows, nav entries, help and error text), `prose` 14/22px (running text, labels,
  buttons, fields), `title` 16/20px (section heads), `display` 22/24px (page titles).
  The `@theme` block clears the defaults with `--text-*: initial` and declares the five
  steps as `--text-<step>`, so Tailwind's `text-sm`, `text-base`, `text-lg` and the rest
  compile to nothing in the project and a stray default size is visible in review.
  Where the Voltz form layer uses Tailwind's 14px and 12px, Outrider uses `prose` for
  labels and controls and `data` for help and errors.
- **3.6 (M)** No colour value appears outside the two theme blocks and the
  `@theme inline` mapping that wraps them: no hex, no `rgb()`, no `hsl()` in TSX, in
  Tailwind arbitrary values or in a `style` attribute. The two permitted exceptions
  are the `theme-color` metas in `index.html` and logo colours declared as variables
  in `:root`.
- **3.7 (M)** Spacing, duration and easing come from Tailwind's scale. A `style`
  attribute, object or string, for anything a token covers is banned. If a value is
  missing, it is added to the `@theme` block with a comment saying why, never at the
  call site.
- **3.8 (M)** Tailwind v4 is configured in CSS. There is no `tailwind.config` file.
  One stylesheet is the token layer: it imports Tailwind and holds the two theme
  blocks (3.2), the `@theme inline` mapping (3.1), the `@theme` block that replaces
  the radius and type scales (3.4, 3.5) and the dark variant (4.2). A theme file the
  port's CLI generates (`solid-ui.css`) is folded into that stylesheet or becomes it,
  rewritten to the variable set in 3.1.

## 4 Themes

- **4.1 (M)** Every new surface ships a light theme and a dark theme of equal
  completeness. A dark theme that is a partial override, or a light theme that is
  the only tested one, does not meet this rule.
- **4.2 (M)** The theme is the `.dark` class on the root element, declared to
  Tailwind once as `@custom-variant dark (&:where(.dark, .dark *));`. Because every
  colour is a variable, components carry no `dark:` utilities of their own. A `dark:`
  utility in application code is a sign the token layer has a gap.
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

- **5.1 (M)** The surfaces are the Voltz dashboard's. Content that is read (a form, a
  record's facts, a table that heads a page) sits in a card: `bg-card` on the
  `bg-background` ground, the `card` radius, a `--border` hairline at full strength
  and a flat shadow. A table or list scanned under a section's heading sits on a sheet:
  a rule above it, rules between its rows, and no box. The chrome is the Voltz
  dashboard's shell: from `md` a 256px rail on the card surface beside the page,
  holding the mark, the navigation and, at its foot, the connect page's link, the
  theme control and the version, and at every width a top bar over the page
  region, 56px below `md` and 64px from it so its rule meets the rail header's.
  The bar holds the page's breadcrumb trail, which each page fills with itself
  last, and below `sm` only that last crumb, and below `md` the button that opens
  the same rail in a drawer (the `Sheet` part) with a focus trap, Escape and a
  scrim. The trail is a page's way back, so no page draws a back link of its own.
  The page region is the one that scrolls and owns the gutter (16, 24 and 32px),
  and a page sits in a container `max-w-7xl` wide, and a form page or a page that
  holds one short block in one `max-w-3xl` wide. Surfaces do not nest: no card
  inside a card without a reason a reviewer can read.
- **5.2 (M)** Borders separate, shadows do not. A card carries Tailwind's `shadow-xs`,
  the Voltz panel's flat 1px shadow, in both themes, and nothing deeper. Gradients,
  glass effects, blurred backdrops (other than a dialog scrim), decorative blobs and
  gradient text are banned.
- **5.3 (M)** The layout works at 390px wide with no horizontal page scroll, at
  1280px with no table scrolling inside its wrapper, and at 200 percent zoom.
  Below `md` a table's rows become a card each, or a ruled row each on a sheet
  section, so narrowing the window never costs a column. On a card every cell shows
  its label over its value. A ruled row puts the record's name on its first line and
  the rest after it, a label only before a value no chip names.
- **5.4 (M)** Text never wraps mid-word. Short columns (a region, a state, a
  timestamp) are `whitespace-nowrap`, name columns carry a minimum width, and long
  values such as email addresses and branch names are allowed to wrap. A column
  that is not short is never `nowrap`.
- **5.5 (M)** Hierarchy comes from weight and size, not from more boxes: page title in
  `display` semibold, section heads in `title` semibold, table heads in `mini` muted,
  a fact's label muted beside or above its value, values regular. A page where every
  value sits at one weight is unfinished.
- **5.6 (R)** Line length for running text stays under 80 characters. Dense data views
  may exceed it in tables, never in running text.
- **5.7 (M)** A row's facts are separate facts or columns, never one string joined by
  middle dots. Mono is only for code-like values (a URL, a host, a fingerprint, a rule
  id, a version), never a whole row. Numbers and times in a column are
  `tabular-nums`. No label is uppercase.

## 6 Elements and components

- **6.1 (M)** Buttons are the Voltz dashboard's four variants: `default` (the primary
  action, blue), `secondary` (a real alternative beside it, the muted fill), `ghost`
  (Cancel, dismiss and low-weight inline actions) and `destructive` (its danger
  button, a 10% destructive tint inside a 40% edge). Every text variant shares one
  box, so buttons placed side by side line up. The sizes are default, `sm` (the one
  size modifier), `icon` (36px) and `icon-sm` (28px), and every size grows to 44px
  under a coarse pointer. One primary action per view and one per dialog. A
  destructive action is `destructive` and sits behind a confirmation.
- **6.2 (M)** A control that starts slow work shows it: a `busy` state renders a
  spinner, sets `aria-busy`, disables the control and keeps its label in the DOM. Icon
  buttons dim when busy the same way text buttons do.
- **6.3 (M)** Status is a chip, the Voltz dashboard's, built on the `Badge` part: tone
  variants `ok`, `warn`, `bad`, `info` and `muted`, and `neutral`, radius `chip`,
  `mini` text at medium weight, filled and never outlined. A tone is a 10% tint with
  the tone as text, muted is the muted surface, and neutral is the muted surface with
  the foreground as text, for a mark that needs weight and spends no tone. The word
  carries the meaning and the tint is emphasis. A tone means one thing on a screen,
  so a mark never takes a severity's tone. Something in motion that the owner started
  is `info`. The application maps every status, level, severity and mark to a tone in
  one place. Severity follows the Voltz report's bands: critical is `bad`, high is
  `warn`, and medium, low and info are `muted`.
- **6.4 (M)** Forms use `Label` plus `Input`, `Select`, `Textarea` from the primitives,
  wrapped by a `Field` that wires the id, the help text and the error through
  `aria-describedby`. A placeholder never stands in for a label. Native checkbox and
  radio inputs are banned, the primitives' `Checkbox` and `RadioGroup` parts replace
  them.
- **6.5 (M)** An exclusive choice rendered as a segmented control is the primitives'
  `RadioGroup`, never a `ToggleGroup`. A radio group checks on arrow keys, a toggle
  group only moves focus, and a screen reader user who hears "radio" expects the
  former.
- **6.6 (M)** Dialogs are the `Dialog` and `AlertDialog` parts: named, focus
  contained, closed by Escape, and they return focus to the control that opened them,
  including when the opener was rendered from state. A form dialog does not close on
  an outside click. A confirmation places initial focus on the cancel control.
- **6.7 (M)** Every interactive element handles hover, focus, active, disabled and
  busy. Icon-only controls carry an `aria-label`. Every list rendered from data goes
  through `<For>`, never `Array.map` in JSX. A list of server records is keyed by the
  record's id (`keyed={(item) => item.id}`), so a refetch that replaces the objects
  keeps each row, its focus and its local state. `keyed={false}`, Solid 1's `<Index>`,
  is only for lists whose position is the identity.
- **6.8 (M)** Props are never destructured, in the parameter list or in the body,
  because a destructured prop is read once and stops updating. Read `props.name` where
  the value is used. Splitting and defaulting props use `omit` and `merge`, which keep
  them reactive. A deliberate one-time read is an explicit `untrack` with a comment
  saying why.
- **6.9 (M)** A signal, a store or a prop is read where it is used: in JSX, in a
  `createMemo`, in an effect's compute function, or in the event handler that needs
  its current value. A reactive value copied into a plain variable in the component
  body is stale from then on, which is Solid's form of a stale closure. Solid's
  top-level read warning is a defect, not noise.
- **6.10 (M)** A value derived from reactive values is a `createMemo`, or a plain
  accessor function when it is cheap. It is never a signal that an effect keeps in
  sync. A memo or an effect's compute function never writes a signal or a store.
- **6.11 (M)** `createEffect` is for side effects that leave Solid's graph: the DOM
  outside JSX, storage, a third-party widget, the document title. Its compute function
  reads exactly what the effect depends on, and its apply function does the work and
  returns the cleanup. Fetching in an effect is banned, server data comes through
  TanStack Solid Query (6.12).
- **6.12 (M)** Server state lives only in TanStack Solid Query. Query data is read from
  the query where it is used, never copied into a signal or a store, and changes only
  through a mutation and the query client (invalidation or `setQueryData`). Local UI
  state (an open panel, a selected row, a filter) lives in signals and stores and
  never holds server data. An edit form's draft is local state, seeded from the
  query's data when the form opens and sent back through a mutation.

## 7 States

- **7.1 (M)** Every view that loads data handles four states: loading, empty, error
  and loaded, read from the query's own status, never from a loading flag kept by
  hand. A view that handles only the loaded state is unfinished.
- **7.2 (M)** Loading is a skeleton shaped like the content, not a centred spinner.
  A skeleton and an empty state sit on the surface the loaded content takes: under a
  sheet section a rule, never a card. Empty state copy says what would be here and
  how to put something here. Error
  state always offers a retry and names what failed.
- **7.3 (M)** Inline messaging is the `Alert` part, the Voltz dashboard's banner, in
  `info`, `warn` and `bad` tones: the `card` radius, the tone's icon, and for warn and
  bad a 6% tint of the tone inside its edge at 40%.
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
  token test (11.1). They are the pairs the Voltz panel palette's own token test
  measures, plus the tints Outrider's parts draw. Text: `--foreground` on the ground,
  the card, the popover and `--muted` 7:1, `--muted-foreground` on the ground, the
  card and `--muted` 4.5:1, `--secondary-foreground` and `--accent-foreground` on
  theirs 4.5:1, `--primary-foreground` on `--primary` and on its hover 4.5:1,
  `--primary` on the ground, the card and its 10% and 15% tints 4.5:1, each tone's
  `-foreground` on the tone 4.5:1, each tone on the ground, the card and its 10% chip
  4.5:1, `--foreground` on each chip 7:1, and `--foreground` and `--muted-foreground`
  on each 6% alert tint 7:1 and 4.5:1. Edges: `--ring` on the ground and the card 3:1,
  `--boundary` against the card, the ground and `--muted` 3:1, `--border` against the
  ground and the card 1.25:1 so hairlines show.
- **8.4 (M)** A control's edge (a field, a checkbox, a radio) is `--boundary`, which
  holds the 3:1 non-text floor (8.3). `--input` is the strong rule, a surface's own
  boundary, and never a control's edge.
- **8.5 (M)** Text is never absolute black on absolute white in light mode. Links in
  running text are underlined at rest.

## 9 Motion

- **9.1 (M)** Motion answers a person's action. The primitives' open and close
  transitions are the only entrance and exit motion. Scroll-triggered reveals,
  staggered fades and hover transforms on cards are banned.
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
  HSL to sRGB, asserts the floors in 8.3 for both themes, a tint composed over the
  card and over the ground, and asserts key parity between the blocks. It runs in the
  unit suite so a palette change that breaks a floor fails the gate.
- **11.2 (M)** A style guard test reads the source tree and fails on: a radius off the
  ladder, a transition without named properties, a Tailwind default type size, a
  hex or `rgb()` or `hsl()` value outside the theme blocks and the `@theme inline`
  mapping, a `style` attribute, a `dark:` utility in application code.
- **11.3 (M)** Component tests query by role and name, never by class. Keyboard
  contracts (Escape, focus return, arrow selection, tab order) are pinned by tests
  on the wrapper components, not left to the primitive's own suite.
- **11.4 (M)** A theme test covers `readTheme`, `applyTheme` and `setTheme` including
  a storage that throws. Mocks are restored in `afterEach`, never inside a test body.
- **11.5 (M)** The gate for a UI change is `tsc --noEmit`, the linter (biome) with
  zero errors, the unit suite, and the production build. biome runs with its Solid
  domain at `all` and every rule in it at error, so destructured props (6.8) and a
  data list built with `Array.map` (6.7) fail the gate. A change that touches fonts or
  the stylesheet also runs the build, because type checking does not.
- **11.6 (M)** Before acceptance the surface is exercised on a fake API that can put
  every view into every state, and looked at in both themes at 1440 and 390 wide.

## 12 Process

- **12.1 (M)** Direction (1.1) is decided before the plan. The plan names the
  primitives to generate, the wrappers to write, the pages to move, the tests to
  change, and the commit boundaries. Implementation runs on its own branch or
  worktree, never on the integration branch.
- **12.2 (M)** Every UI change is reviewed by someone other than its author with two
  lenses: Solid correctness (destructured props, reads outside a tracking scope, memos
  and effects, list keying, server state placement) and accessibility (roles, names,
  keyboard, focus, contrast). Findings are fixed before the gate, not deferred behind
  it.
- **12.3 (M)** Deviations from this standard are written down where the change is
  recorded, with the reason, so the next person can tell a decision from an
  accident.
- **12.4 (R)** When the owner rejects a look, the rebuild changes the layer that was
  wrong and keeps the rest. A rejected theme is a token change, a rejected element
  set is a primitives change, a rejected flow is a page change. Rebuilding
  everything to fix one layer is how a second rejection happens.

## 13 Banned

The checklist reviewers run. Any item present blocks the change.

- A hand-rolled element a generated part covers (2.3)
- A component library added as a runtime dependency for the elements (2.2)
- A colour value outside the two theme blocks and the `@theme inline` mapping (3.6)
- A warm or tinted page ground (3.3)
- A `dark:` utility in application code (4.2)
- A theme block missing a key the other block has (3.2)
- A Tailwind default type size (3.5)
- A radius off the ladder (3.4)
- A `style` attribute for anything a token covers (3.7)
- A `tailwind.config` file (3.8)
- A gradient, a glass effect, gradient text, a decorative blob (5.2)
- A card inside a card without a written reason (5.1)
- Text wrapping mid-word, or `nowrap` on a long column (5.4)
- A page where every value sits at one weight (5.5)
- Facts joined by middle dots, mono on a value that is not code-like, an uppercase
  label (5.7)
- A native checkbox or radio (6.4)
- A `ToggleGroup` standing in for an exclusive choice (6.5)
- A dialog without a name, focus containment, Escape or focus return (6.6)
- A busy control that looks unchanged while it runs (6.2)
- An icon-only control without an `aria-label` (6.7)
- A data list rendered with `Array.map`, or a list of server records not keyed by id
  (6.7)
- Destructured props (6.8)
- A reactive value copied into a plain variable in a component body (6.9)
- A signal kept in sync by an effect, or a write inside a memo (6.10)
- Fetching in an effect (6.11)
- Query data copied into a signal or a store (6.12)
- A view that handles only the loaded state, or a loading flag kept by hand (7.1)
- A clipped focus ring (8.1)
- Entrance animation or hover transforms (9.1)
- `transition: all` (9.2)
- All-caps labels, exclamation marks, emoji, marketing copy (10.1, 10.2)
- A test that queries by class (11.3)
- A surface the product owner has not looked at in both themes (1.3)

---

## Appendix A, private visual reference

The look this standard writes down is the Voltz dashboard's (`src/frontend` in the
Voltz monorepo): its design standard (`docs/Frontend/Design-Standards.md`), the panel
palette its shell wears (`html[data-surface='panel']` in `src/index.css`), its type
scale and radius steps (`tailwind.config.ts`), its card, sheet, button, field, label
and banner classes (`src/index.css`), its shell (`components/AppLayout.tsx`) and its
`PageHeader`, `Section`, `Chip`, `EmptyState` and `ResponsiveTable`
(`components/ui`). The panel palette is the Voltz Deployment Panel's own
(`src/deploypanel/web`, commit 9206f1567, 2026-09-30), which first carried this look.
Both are private React applications on Tailwind 3, so Outrider ports their values,
rules and layout to the stack in section 2 and never their code. Nobody outside the
owner can open them, so they are a reference only.

## Appendix B, what HRW does not decide

- The application's information architecture, page set and flows. Those come from
  the brief and its spec.
- The exact hue of `--primary` beyond "blue, tuned per theme". The owner sets it.
