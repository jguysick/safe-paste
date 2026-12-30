# Safe Paste

Safe Paste is a free web page that checks text **before** a worker pastes it into an AI tool. Paste text, press one button, and read a plain result: a risk level, then each thing it found and why it matters.

It is built by **Accidental Competence Studios (ACS)**. It has no account, no payment, no tracking, and no server.

## What it does

Safe Paste looks for two kinds of trouble:

1. **Hidden instructions** aimed at an AI tool. Examples: "ignore previous instructions", hidden Unicode characters, hidden HTML text, suspicious HTML comments, encoded payloads, role-override tricks, and requests for the system prompt.
2. **Private data** that should not be sent. Examples: email addresses, phone numbers, card-like numbers, API keys and tokens, private keys, street addresses, Social Security numbers, and passport or ID numbers.

Each finding shows:

- the piece of text it came from,
- a one-sentence reason in ordinary words,
- what "Clean it" will do with it (remove it or mask it).

The risk level is **No risks found**, **Low risk**, **Medium risk**, or **High risk**.

"Clean it" makes a separate clean copy. It removes hidden instructions and invisible characters, and masks private data. The page shows the clean copy first and never changes the text in the box. The user can then press **Copy cleaned text**.

## Privacy: where text goes

Nothing you paste leaves the page.

- The page runs fully in the browser. There is no backend.
- `index.html` has a Content Security Policy with `default-src 'none'` and `connect-src 'none'`. The browser blocks network connections from the page.
- `public/_headers` sends the same policy, plus other safety headers, when the site is on Cloudflare Pages.
- `src/app.js` and `src/engine.js` use no `fetch`, `XMLHttpRequest`, `WebSocket`, or other network calls.
- `tests/privacy.test.js` checks these claims.

The only external link on the page is the "Read the code" link in the footer. It opens GitHub only when the user clicks it.

## Run it on your computer

You need [Node.js](https://nodejs.org) version 22 or newer. Install the current long-term release if you are not sure.

Open a terminal in this folder, then run:

```bash
npm install
npm run build
npm run preview
```

Open the address the terminal prints (usually `http://localhost:4173`). Press `Ctrl + C` in the terminal to stop it.

When you change a file, run `npm run build` and `npm run preview` again.

## Run the tests

```bash
npm test
```

This runs the tests for the rule engine, the page, and the no-network rules. You should see every test pass.

To run one test file while working:

```bash
npx vitest run tests/engine.test.js
```

## Edit the rule list

The rule list is the data file [`src/rules.json`](src/rules.json). You do not need to edit JavaScript to add a pattern, change a weight, or change the wording of a finding.

The file has four parts:

- `categories`: the groups shown in the result. Each needs a `label` and a `description`.
- `risk`: how weights become a risk level.
- `rules`: the list of checks. Each rule is one thing Safe Paste looks for.

### What a rule means

| Field | What to put there |
| --- | --- |
| `id` | A short name with no spaces. It must be unique. |
| `category` | A key from `categories`, such as `hidden` or `private`. |
| `title` | The short heading on the finding card. |
| `detector` | `regex`, `invisible`, `card`, or `encoded_payload`. See below. |
| `weight` | A number from 0 to 100. A bigger number means more risk. |
| `description` | One plain sentence that starts with "This..." and says why the finding matters. |
| `clean` | `remove` cuts the text out. `mask` replaces it. `none` leaves it for a manual edit. |
| `replacement` | The text used for a `mask` rule, such as `[email]`. Required when `clean` is `mask`. |
| `pattern` or `patterns` | The regular expression text for `regex` or `invisible` rules. Use `patterns` for a list of alternatives. |
| `flags` | Usually `gi` (ignore case, find all) or `g` (case-sensitive, find all). |
| `group` | Optional. A number for a bracketed capture group in the pattern. Safe Paste then uses only that captured part as the finding. |
| `config` | Extra settings for `card` and `encoded_payload` rules. |

The four detector types:

- **`regex`** matches a regular expression. This is the normal choice for a new phrase, key format, or number format. Remember that JSON needs two backslashes where a regular expression needs one, for example `"\\bsecret\\b"`.
- **`invisible`** matches invisible characters. The finding shows their code points, such as `[U+200B zero width space]`.
- **`card`** finds numbers with 13 to 19 digits (spaces and hyphens are allowed) that pass the Luhn checksum used by most payment cards. Set `config.minDigits` and `config.maxDigits` to change the range.
- **`encoded_payload`** decodes base64, hex, and percent-encoded blocks. It only flags a block when the decoded text matches one of `config.instructionRuleIds` or one of `config.suspiciousTerms`. `config.minLength` sets the shortest token it will decode.

### How weights make a risk level

The highest finding weight is the starting score. Each extra finding adds `risk.addPerExtraFinding` points. The score stops at 100.

Then the score is compared with `risk.levels`:

- `minScore` 0: No risks found
- `minScore` 1: Low risk
- `minScore` 30: Medium risk
- `minScore` 70: High risk

The level with the highest `minScore` that the score reaches is the level shown.

### Add a word or phrase

1. Open `src/rules.json` in any text editor.
2. Find a rule like `prompt-injection` or `email`.
3. Copy the whole rule block, from `{` to `}`.
4. Paste it after the original block and put a comma between the two blocks.
5. Change `id`, `title`, `description`, `pattern`, and `weight`.
6. Save the file.
7. Run `npm test`. If the file is broken, the test tells you which rule has a problem.
8. Run `npm run build` and `npm run preview` to see it on the page.

Keep these JSON rules in mind:

- Use double quotes around names and text.
- Put a comma between items, but not after the last item in a list.
- JSON does not allow comments.
- If you put a backslash in a pattern, double it.
- Run `npm test` after every change.

## Use the engine in another tool

The detection engine is one file: [`src/engine.js`](src/engine.js). It has no page code, no DOM access, no network calls, and no imports. Pass it any rule list with the same shape as `src/rules.json`.

```js
import { createScanner } from './src/engine.js';

const scanner = createScanner(yourRuleSet);
const result = scanner.scan(text);
const cleaned = scanner.clean(text, result.findings);
```

`result.risk` has the level, label, message, and score. `result.findings` has the piece of text and reason for each finding. `cleaned.text` is the clean copy.

## Host it on Cloudflare Pages

The site is a static folder after `npm run build`. Cloudflare Pages can host it for free.

1. Put the final code on GitHub at `jguysick/safe-paste`, on the `main` branch. `main` is the released version. `develop` is the working branch.
2. Sign in at [dash.cloudflare.com](https://dash.cloudflare.com).
3. Go to **Workers & Pages**, choose **Create**, then **Pages**, then **Connect to Git**.
4. Pick the `jguysick/safe-paste` repository.
5. Use these settings:
   - Project name: `safe-paste`
   - Production branch: `main`
   - Framework preset: `None` (or `Vite`)
   - Build command: `npm run build`
   - Build output directory: `dist`
6. Do not add environment variables. There are no secrets.
7. Choose **Save and Deploy**.

Cloudflare gives you a public address such as `https://safe-paste.pages.dev`. After that, each push to `main` deploys a new release. Pushes to `develop` do not go live.

The file `public/_headers` is copied to `dist/_headers` by the build. Cloudflare Pages reads it and adds the connection-blocking headers to the live site. You do not need to set headers by hand.

## Files in this project

| File | What it is for |
| --- | --- |
| `index.html` | The page text and structure. |
| `src/styles.css` | The look of the page. Mobile first. |
| `src/app.js` | Page behavior: buttons, result cards, clean preview, copy. |
| `src/engine.js` | The reusable rule engine. No page code. |
| `src/rules.json` | The editable rule list. |
| `public/_headers` | Response headers for Cloudflare Pages. |
| `public/favicon.svg` | The small clipboard icon. |
| `tests/` | Automated tests for the engine, the page, and privacy. |
| `dist/` | Built site. Made by `npm run build`. Not stored in Git. |

## Limits

Safe Paste follows patterns. It can miss things, and it can flag something harmless. It is a helper, not a guarantee. Read the text once yourself before you send it.

Do not use a real card number, password, or key when trying the tool. Use test data.
