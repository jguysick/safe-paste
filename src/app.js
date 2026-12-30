import rules from './rules.json';
import { createScanner } from './engine.js';

const scanner = createScanner(rules);

function requireElement(root, id) {
  const element = root.getElementById(id);
  if (!element) throw new Error(`Safe Paste could not find #${id}.`);
  return element;
}

function makeElement(tagName, className, text) {
  const element = document.createElement(tagName);
  if (className) element.className = className;
  if (text !== undefined) element.textContent = text;
  return element;
}

function plural(count, singular, pluralForm = `${singular}s`) {
  return count === 1 ? singular : pluralForm;
}

function actionLabel(finding) {
  if (finding.clean === 'remove') return 'Clean it: remove';
  if (finding.clean === 'mask') return `Clean it: mask as ${finding.replacement || '[masked]'}`;
  return 'Edit by hand';
}

function legacyCopy(text) {
  const helper = document.createElement('textarea');
  helper.value = text;
  helper.setAttribute('readonly', '');
  helper.className = 'clipboard-helper';
  document.body.appendChild(helper);
  helper.select();
  let copied = false;
  try {
    copied = typeof document.execCommand === 'function' && document.execCommand('copy');
  } catch {
    copied = false;
  }
  helper.remove();
  return copied;
}

export function initApp(root = document) {
  const elements = {
    input: requireElement(root, 'input-text'),
    charCount: requireElement(root, 'char-count'),
    clearButton: requireElement(root, 'clear-button'),
    inputError: requireElement(root, 'input-error'),
    checkButton: requireElement(root, 'check-button'),
    emptyState: requireElement(root, 'empty-state'),
    resultRegion: requireElement(root, 'result-region'),
    riskBanner: requireElement(root, 'risk-banner'),
    resultTitle: requireElement(root, 'result-title'),
    riskMessage: requireElement(root, 'risk-message'),
    riskScore: requireElement(root, 'risk-score'),
    riskStampMark: requireElement(root, 'risk-stamp-mark'),
    findings: requireElement(root, 'findings'),
    resultActions: requireElement(root, 'result-actions'),
    cleanButton: requireElement(root, 'clean-button'),
    cleanRegion: requireElement(root, 'clean-region'),
    cleanStatus: requireElement(root, 'clean-status'),
    cleanOutput: requireElement(root, 'clean-output'),
    copyButton: requireElement(root, 'copy-button'),
    copyStatus: requireElement(root, 'copy-status'),
    announcer: requireElement(root, 'sr-announcer'),
  };

  let state = {
    source: '',
    result: null,
    cleaned: null,
  };

  function prefersReducedMotion() {
    return typeof window !== 'undefined'
      && typeof window.matchMedia === 'function'
      && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  }

  function announce(message) {
    elements.announcer.textContent = '';
    elements.announcer.textContent = message;
  }

  function focusRegion(region) {
    if (typeof region.focus === 'function') region.focus({ preventScroll: true });
    if (typeof region.scrollIntoView === 'function') {
      region.scrollIntoView({
        behavior: prefersReducedMotion() ? 'auto' : 'smooth',
        block: 'start',
      });
    }
  }

  function updateCharacterCount() {
    const count = elements.input.value.length;
    elements.charCount.textContent = `${count.toLocaleString('en-US')} ${plural(count, 'character')}`;
    elements.clearButton.disabled = count === 0;
  }

  function hideInputError() {
    elements.inputError.hidden = true;
    elements.input.removeAttribute('aria-invalid');
  }

  function showInputError() {
    elements.inputError.hidden = false;
    elements.input.setAttribute('aria-invalid', 'true');
  }

  function resetCleanPreview() {
    elements.cleanRegion.hidden = true;
    elements.cleanStatus.textContent = '';
    elements.cleanOutput.textContent = '';
    elements.cleanOutput.classList.remove('is-empty');
    elements.copyButton.disabled = false;
    elements.copyButton.textContent = 'Copy cleaned text';
    elements.copyButton.classList.remove('is-copied');
    elements.copyStatus.textContent = '';
  }

  function hideResults() {
    state = { source: '', result: null, cleaned: null };
    elements.resultRegion.hidden = true;
    elements.emptyState.hidden = false;
    elements.cleanButton.disabled = false;
    elements.cleanButton.textContent = 'Clean it';
    elements.findings.replaceChildren();
    resetCleanPreview();
  }

  function buildClearCard() {
    const card = makeElement('div', 'clear-card');
    const mark = makeElement('span', 'clear-mark', 'OK');
    mark.setAttribute('aria-hidden', 'true');
    const copy = makeElement('div', 'clear-copy');
    copy.append(
      makeElement('h3', null, 'No hidden instructions or private data found.'),
      makeElement(
        'p',
        null,
        'Nothing in this text matched the Safe Paste rule list. Read it once yourself before you send it.',
      ),
    );
    card.append(mark, copy);
    return card;
  }

  function buildFindingCard(finding) {
    const card = makeElement('li', 'finding');
    const top = makeElement('div', 'finding-top');
    top.append(
      makeElement('span', 'finding-tag', finding.categoryLabel),
      makeElement('span', 'finding-action', actionLabel(finding)),
    );

    const title = makeElement('h4', 'finding-title', finding.title);
    const snippet = makeElement('blockquote', 'finding-snippet');
    snippet.append(makeElement('code', null, finding.snippet));

    const reason = makeElement('p', 'finding-reason');
    reason.append(
      makeElement('strong', null, 'Why: '),
      document.createTextNode(finding.description),
    );

    card.append(top, title, snippet, reason);
    return card;
  }

  function buildFindingGroup(categoryKey, category, findings) {
    const group = makeElement('section', 'finding-group');
    group.dataset.category = categoryKey;

    const head = makeElement('div', 'group-head');
    head.append(
      makeElement('h3', null, category.label),
      makeElement('span', 'group-count', `${findings.length} found`),
    );

    const list = makeElement('ul', 'finding-list');
    for (const finding of findings) list.append(buildFindingCard(finding));

    group.append(head, makeElement('p', 'group-desc', category.description), list);
    return group;
  }

  function renderResult(result) {
    const { risk, findings } = result;
    elements.riskBanner.dataset.level = risk.level;
    elements.resultTitle.textContent = risk.label;
    elements.riskMessage.textContent = risk.message;
    elements.riskStampMark.textContent = risk.level === 'clear' ? 'OK' : risk.level === 'high' ? '!' : '?';
    elements.riskScore.textContent = findings.length === 0
      ? 'Risk score: 0 out of 100.'
      : `Risk score: ${risk.score} out of 100, from ${findings.length} ${plural(findings.length, 'finding')}.`;

    elements.findings.replaceChildren();

    if (findings.length === 0) {
      elements.findings.append(buildClearCard());
    } else {
      for (const [categoryKey, category] of Object.entries(rules.categories)) {
        const categoryFindings = findings.filter((finding) => finding.category === categoryKey);
        if (categoryFindings.length > 0) {
          elements.findings.append(buildFindingGroup(categoryKey, category, categoryFindings));
        }
      }
    }

    elements.resultActions.hidden = result.counts.cleanable === 0;
    elements.cleanButton.disabled = false;
    elements.cleanButton.textContent = 'Clean it';
    resetCleanPreview();
  }

  function handleInput() {
    updateCharacterCount();
    if (elements.input.value.trim().length > 0) hideInputError();
    if (!elements.resultRegion.hidden || !elements.cleanRegion.hidden) hideResults();
  }

  function handleClear() {
    elements.input.value = '';
    updateCharacterCount();
    hideInputError();
    hideResults();
    elements.input.focus();
  }

  function handleCheck() {
    const source = elements.input.value;
    if (source.trim().length === 0) {
      hideResults();
      showInputError();
      announce('Paste some text first.');
      elements.input.focus();
      return;
    }

    hideInputError();
    const result = scanner.scan(source);
    state = { source, result, cleaned: null };

    renderResult(result);
    elements.emptyState.hidden = true;
    elements.resultRegion.hidden = false;

    announce(
      `${result.risk.label}. ${result.counts.total} ${plural(result.counts.total, 'finding')}.`,
    );
    focusRegion(elements.resultRegion);
  }

  function handleClean() {
    if (!state.result || state.source.trim().length === 0) return;
    const cleaned = scanner.clean(state.source, state.result.findings);
    const cleanCheck = scanner.scan(cleaned.text);
    const hasCopy = cleaned.text.trim().length > 0;
    state.cleaned = cleaned;

    elements.cleanRegion.hidden = false;

    if (hasCopy) {
      elements.cleanOutput.textContent = cleaned.text;
      elements.cleanOutput.classList.remove('is-empty');
    } else {
      elements.cleanOutput.textContent = 'Nothing is left after cleaning.';
      elements.cleanOutput.classList.add('is-empty');
    }

    if (!hasCopy) {
      elements.cleanStatus.dataset.level = 'clear';
      elements.cleanStatus.textContent = 'Nothing is left after cleaning. Edit the text above or start with a new paste.';
    } else if (cleanCheck.counts.total === 0) {
      elements.cleanStatus.dataset.level = 'clear';
      elements.cleanStatus.textContent = 'Clean copy check: no risks found.';
    } else {
      elements.cleanStatus.dataset.level = cleanCheck.risk.level;
      elements.cleanStatus.textContent = `Clean copy check: ${cleanCheck.risk.label}. Some flagged text is still there, so edit it by hand.`;
    }

    elements.copyButton.disabled = !hasCopy;
    elements.copyButton.textContent = 'Copy cleaned text';
    elements.copyButton.classList.remove('is-copied');
    elements.copyStatus.textContent = '';

    elements.cleanButton.disabled = true;
    elements.cleanButton.textContent = 'Clean copy shown below';

    announce(hasCopy ? 'Clean copy ready. Check it before you copy.' : 'Cleaning left nothing to copy.');
    focusRegion(elements.cleanRegion);
  }

  async function handleCopy() {
    if (!state.cleaned || state.cleaned.text.trim().length === 0) return;
    const textToCopy = state.cleaned.text;

    try {
      if (typeof navigator !== 'undefined' && navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        await navigator.clipboard.writeText(textToCopy);
      } else if (!legacyCopy(textToCopy)) {
        throw new Error('Copy is not available.');
      }

      elements.copyButton.textContent = 'Copied';
      elements.copyButton.classList.add('is-copied');
      elements.copyStatus.textContent = 'Copied to your clipboard.';
      announce('Cleaned text copied.');
    } catch {
      elements.copyStatus.textContent = 'Could not copy automatically. Select the clean copy above and copy it by hand.';
    }
  }

  elements.input.addEventListener('input', handleInput);
  elements.clearButton.addEventListener('click', handleClear);
  elements.checkButton.addEventListener('click', handleCheck);
  elements.cleanButton.addEventListener('click', handleClean);
  elements.copyButton.addEventListener('click', handleCopy);

  elements.input.addEventListener('keydown', (event) => {
    if (event.key === 'Enter' && (event.ctrlKey || event.metaKey)) {
      event.preventDefault();
      handleCheck();
    }
  });

  updateCharacterCount();
  return { scanner };
}

if (typeof document !== 'undefined' && document.getElementById('checker')) {
  initApp(document);
}
