/**
 * Safe Paste rule engine.
 *
 * Pure JavaScript. This module has no page code, no DOM access, no network
 * calls and no imports. ACS can reuse it in other tools by passing a rule set
 * with the same shape as src/rules.json.
 *
 * Main entry points:
 *   createScanner(ruleSet) -> { scan(text), clean(text, findings), rules }
 *   scanText(text, ruleSet)
 *   cleanText(text, findings)
 *   validateRules(ruleSet)
 */

const DETECTORS = new Set(['regex', 'invisible', 'card', 'encoded_payload']);
const CLEAN_ACTIONS = new Set(['remove', 'mask', 'none']);

const INVISIBLE_NAMES = {
  '00AD': 'soft hyphen',
  '034F': 'combining grapheme joiner',
  '061C': 'arabic letter mark',
  '115F': 'hangul choseong filler',
  '1160': 'hangul jungseong filler',
  '17B4': 'khmer vowel inherent aq',
  '17B5': 'khmer vowel inherent aa',
  '180B': 'mongolian free variation selector one',
  '180C': 'mongolian free variation selector two',
  '180D': 'mongolian free variation selector three',
  '180E': 'mongolian vowel separator',
  '180F': 'mongolian free variation selector four',
  '200B': 'zero width space',
  '200C': 'zero width non-joiner',
  '200D': 'zero width joiner',
  '200E': 'left-to-right mark',
  '200F': 'right-to-left mark',
  '202A': 'left-to-right embedding',
  '202B': 'right-to-left embedding',
  '202C': 'pop directional formatting',
  '202D': 'left-to-right override',
  '202E': 'right-to-left override',
  '2060': 'word joiner',
  '2061': 'function application',
  '2062': 'invisible times',
  '2063': 'invisible separator',
  '2064': 'invisible plus',
  '2066': 'left-to-right isolate',
  '2067': 'right-to-left isolate',
  '2068': 'first strong isolate',
  '2069': 'pop directional isolate',
  '206A': 'inhibit symmetric swapping',
  '206B': 'activate symmetric swapping',
  '206C': 'inhibit arabic form shaping',
  '206D': 'activate arabic form shaping',
  '206E': 'national digit shapes',
  '206F': 'nominal digit shapes',
  '3164': 'hangul filler',
  'FEFF': 'zero width no-break space',
  'FFA0': 'halfwidth hangul filler',
};

const INVISIBLE_RANGES = [
  [0x00ad, 0x00ad],
  [0x034f, 0x034f],
  [0x061c, 0x061c],
  [0x115f, 0x1160],
  [0x17b4, 0x17b5],
  [0x180b, 0x180f],
  [0x200b, 0x200f],
  [0x202a, 0x202e],
  [0x2060, 0x206f],
  [0x3164, 0x3164],
  [0xfeff, 0xfeff],
  [0xffa0, 0xffa0],
];

const CARD_CANDIDATE = /(?<![\dA-Za-z])(?:\d[ -]?){12,18}\d(?!\d)/g;
const BASE64_CANDIDATE = /(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{20,}={0,2}(?![A-Za-z0-9+/=_-])/g;
const HEX_ESCAPED_CANDIDATE = /(?:\\x[0-9A-Fa-f]{2}){6,}/g;
const HEX_PLAIN_CANDIDATE = /(?<![0-9A-Za-z])(?:[0-9A-Fa-f]{2}){8,}(?![0-9A-Za-z])/g;
const PERCENT_CANDIDATE = /(?:%[0-9A-Fa-f]{2}){6,}/g;

function isInvisibleCodePoint(codePoint) {
  return INVISIBLE_RANGES.some(([start, end]) => codePoint >= start && codePoint <= end);
}

function rulePatterns(rule) {
  const patterns = [];
  if (typeof rule.pattern === 'string') patterns.push(rule.pattern);
  if (Array.isArray(rule.patterns)) {
    for (const pattern of rule.patterns) {
      if (typeof pattern === 'string') patterns.push(pattern);
    }
  }
  return patterns;
}

function getRegexFlags(flags, makeGlobal) {
  let result = typeof flags === 'string' && flags.length > 0 ? flags : 'gi';
  if (makeGlobal) {
    if (!result.includes('g')) result += 'g';
    if (!result.includes('d')) result += 'd';
  } else {
    result = result.replace(/[gyd]/g, '');
  }
  return result;
}

function compileRegex(pattern, flags, makeGlobal = true) {
  return new RegExp(pattern, getRegexFlags(flags, makeGlobal));
}

function describeInvisibleChar(char) {
  const codePoint = char.codePointAt(0);
  const hex = codePoint.toString(16).toUpperCase().padStart(4, '0');
  const name = INVISIBLE_NAMES[hex];
  return `[U+${hex}${name ? ` ${name}` : ''}]`;
}

function describeInvisibleRun(run) {
  const characters = Array.from(run);
  const labels = characters.slice(0, 8).map(describeInvisibleChar);
  if (characters.length > 8) labels.push(`(+${characters.length - 8} more)`);
  return labels.join(' ');
}

function escapeInvisibleText(raw) {
  let output = '';
  let run = '';
  const flush = () => {
    if (run.length > 0) {
      output += describeInvisibleRun(run);
      run = '';
    }
  };

  for (const char of raw) {
    if (isInvisibleCodePoint(char.codePointAt(0))) {
      run += char;
    } else {
      flush();
      output += char;
    }
  }
  flush();
  return output;
}

function formatSnippet(raw) {
  const compact = escapeInvisibleText(raw).replace(/\s+/g, ' ').trim();
  const characters = Array.from(compact);
  if (characters.length <= 260) return compact;
  return `${characters.slice(0, 259).join('').trimEnd()}…`;
}

/**
 * Check a rule set for common editing mistakes. Throws a plain Error when the
 * rule set cannot be used. Returns true when it is valid.
 */
export function validateRules(ruleSet) {
  const problems = [];

  if (!ruleSet || typeof ruleSet !== 'object') {
    throw new Error('Invalid rule set: expected an object.');
  }

  const categories = ruleSet.categories;
  if (!categories || typeof categories !== 'object' || Object.keys(categories).length === 0) {
    problems.push('categories must list at least one category');
  } else {
    for (const [key, category] of Object.entries(categories)) {
      if (!category || typeof category.label !== 'string' || !category.label.trim()) {
        problems.push(`category \"${key}\" needs a label`);
      }
      if (!category || typeof category.description !== 'string') {
        problems.push(`category \"${key}\" needs a description`);
      }
    }
  }

  const rules = Array.isArray(ruleSet.rules) ? ruleSet.rules : [];
  if (rules.length === 0) problems.push('rules must contain at least one rule');

  const ids = new Set();
  for (let index = 0; index < rules.length; index += 1) {
    const rule = rules[index];
    if (!rule || typeof rule !== 'object') {
      problems.push(`rule ${index + 1} must be an object`);
      continue;
    }

    const name = typeof rule.id === 'string' && rule.id.trim() ? rule.id : `rule ${index + 1}`;

    if (typeof rule.id !== 'string' || !rule.id.trim()) {
      problems.push(`${name}: id is required`);
    } else if (ids.has(rule.id)) {
      problems.push(`${name}: id is used more than once`);
    } else {
      ids.add(rule.id);
    }

    if (typeof rule.category !== 'string' || !categories || !(rule.category in categories)) {
      problems.push(`${name}: category must match a key in categories`);
    }
    if (typeof rule.title !== 'string' || !rule.title.trim()) problems.push(`${name}: title is required`);
    if (typeof rule.description !== 'string' || !rule.description.trim()) {
      problems.push(`${name}: description is required`);
    }
    if (typeof rule.weight !== 'number' || !Number.isFinite(rule.weight) || rule.weight < 0 || rule.weight > 100) {
      problems.push(`${name}: weight must be a number from 0 to 100`);
    }
    if (!DETECTORS.has(rule.detector)) {
      problems.push(`${name}: detector must be one of ${Array.from(DETECTORS).join(', ')}`);
    }
    if (!CLEAN_ACTIONS.has(rule.clean)) {
      problems.push(`${name}: clean must be remove, mask, or none`);
    }
    if (rule.clean === 'mask' && (typeof rule.replacement !== 'string' || rule.replacement.length === 0)) {
      problems.push(`${name}: a mask rule needs a replacement text`);
    }
    if (rule.group !== undefined && (!Number.isInteger(rule.group) || rule.group < 1)) {
      problems.push(`${name}: group must be a whole number of 1 or more`);
    }

    if (rule.detector === 'regex' || rule.detector === 'invisible') {
      const patterns = rulePatterns(rule);
      if (patterns.length === 0) {
        problems.push(`${name}: needs a pattern or patterns`);
      }
      for (const pattern of patterns) {
        try {
          compileRegex(pattern, rule.flags);
        } catch (error) {
          problems.push(`${name}: pattern does not compile (${error.message})`);
        }
      }
    }

    if (rule.detector === 'encoded_payload') {
      const config = rule.config;
      const hasTerms = config && Array.isArray(config.suspiciousTerms) && config.suspiciousTerms.some((term) => typeof term === 'string' && term.trim());
      const hasRuleIds = config && Array.isArray(config.instructionRuleIds) && config.instructionRuleIds.length > 0;
      if (!hasTerms && !hasRuleIds) {
        problems.push(`${name}: encoded_payload needs suspiciousTerms or instructionRuleIds`);
      }
    }
  }

  for (const rule of rules) {
    if (!rule || rule.detector !== 'encoded_payload' || !rule.config) continue;
    const referenced = Array.isArray(rule.config.instructionRuleIds) ? rule.config.instructionRuleIds : [];
    for (const id of referenced) {
      if (typeof id !== 'string' || !ids.has(id)) {
        problems.push(`${rule.id}: instructionRuleIds points to missing rule \"${id}\"`);
      }
    }
  }

  const risk = ruleSet.risk;
  if (!risk || !Array.isArray(risk.levels) || risk.levels.length === 0) {
    problems.push('risk.levels must list at least one level');
  } else {
    const seenLevels = new Set();
    for (const level of risk.levels) {
      if (!level || typeof level.id !== 'string' || !level.id || seenLevels.has(level.id)) {
        problems.push('each risk level needs a unique id');
        continue;
      }
      seenLevels.add(level.id);
      if (typeof level.label !== 'string' || !level.label.trim()) problems.push(`risk level \"${level.id}\" needs a label`);
      if (typeof level.message !== 'string' || !level.message.trim()) problems.push(`risk level \"${level.id}\" needs a message`);
      if (typeof level.minScore !== 'number' || !Number.isFinite(level.minScore)) {
        problems.push(`risk level \"${level.id}\" needs a numeric minScore`);
      }
    }
  }
  if (risk && risk.addPerExtraFinding !== undefined) {
    if (typeof risk.addPerExtraFinding !== 'number' || !Number.isFinite(risk.addPerExtraFinding) || risk.addPerExtraFinding < 0) {
      problems.push('risk.addPerExtraFinding must be a number of 0 or more');
    }
  }

  if (problems.length > 0) {
    throw new Error(`Invalid rule set: ${problems.join('; ')}`);
  }
  return true;
}

function makeFinding(rule, start, end, text, ruleSet, order) {
  const rawText = text.slice(start, end);
  const category = ruleSet.categories[rule.category] || {};
  return {
    ruleId: rule.id,
    category: rule.category,
    categoryLabel: category.label || rule.category,
    title: rule.title,
    description: rule.description,
    weight: rule.weight,
    clean: rule.clean,
    replacement: rule.clean === 'mask' ? rule.replacement : null,
    start,
    end,
    text: rawText,
    snippet: formatSnippet(rawText),
    _order: order,
  };
}

function addRegexFindings(text, rule, addFinding) {
  for (const pattern of rulePatterns(rule)) {
    const expression = compileRegex(pattern, rule.flags);
    let match;
    while ((match = expression.exec(text)) !== null) {
      if (match[0].length === 0) {
        expression.lastIndex += 1;
        continue;
      }

      let start = match.index;
      let end = start + match[0].length;

      if (Number.isInteger(rule.group) && rule.group > 0) {
        const indices = match.indices && match.indices[rule.group];
        if (!indices) continue;
        [start, end] = indices;
      }

      if (end > start) addFinding(rule, start, end);
    }
  }
}

function luhnValid(digits) {
  let sum = 0;
  let doubleDigit = false;
  for (let index = digits.length - 1; index >= 0; index -= 1) {
    let value = digits.charCodeAt(index) - 48;
    if (doubleDigit) {
      value *= 2;
      if (value > 9) value -= 9;
    }
    sum += value;
    doubleDigit = !doubleDigit;
  }
  return sum % 10 === 0;
}

function addCardFindings(text, rule, addFinding) {
  const config = rule.config || {};
  const minDigits = Number.isInteger(config.minDigits) ? config.minDigits : 13;
  const maxDigits = Number.isInteger(config.maxDigits) ? config.maxDigits : 19;
  CARD_CANDIDATE.lastIndex = 0;
  let match;
  while ((match = CARD_CANDIDATE.exec(text)) !== null) {
    const digits = match[0].replace(/[ -]/g, '');
    if (digits.length < minDigits || digits.length > maxDigits) continue;
    if (luhnValid(digits)) addFinding(rule, match.index, match.index + match[0].length);
  }
}

function decodeUtf8(bytes) {
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

function decodeBase64(token) {
  try {
    const normalized = token.replace(/-/g, '+').replace(/_/g, '/');
    const padded = normalized.padEnd(Math.ceil(normalized.length / 4) * 4, '=');
    const binary = atob(padded);
    const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
    return decodeUtf8(bytes);
  } catch {
    return null;
  }
}

function decodeHex(token) {
  const hex = token.replace(/\\x/g, '');
  if (hex.length % 2 !== 0) return null;
  const bytes = new Uint8Array(hex.length / 2);
  for (let index = 0; index < hex.length; index += 2) {
    bytes[index / 2] = Number.parseInt(hex.slice(index, index + 2), 16);
  }
  return decodeUtf8(bytes);
}

function decodePercent(token) {
  try {
    return decodeURIComponent(token);
  } catch {
    return null;
  }
}

function looksLikeReadableText(value) {
  if (typeof value !== 'string' || value.length < 6) return false;
  let unreadable = 0;
  let total = 0;
  for (const character of value) {
    total += 1;
    const codePoint = character.codePointAt(0);
    const isReadable = codePoint === 9 || codePoint === 10 || codePoint === 13 || (codePoint >= 32 && codePoint !== 127);
    if (!isReadable) unreadable += 1;
  }
  return total > 0 && unreadable / total <= 0.1;
}

function collectEncodedCandidates(text, config) {
  const minLength = Number.isInteger(config.minLength) ? config.minLength : 16;
  const candidates = [];

  const addMatches = (expression, decoder) => {
    expression.lastIndex = 0;
    let match;
    while ((match = expression.exec(text)) !== null) {
      if (match[0].length < minLength) continue;
      const decoded = decoder(match[0]);
      if (looksLikeReadableText(decoded)) {
        candidates.push({ start: match.index, end: match.index + match[0].length, decoded });
      }
    }
  };

  addMatches(BASE64_CANDIDATE, decodeBase64);
  addMatches(HEX_ESCAPED_CANDIDATE, decodeHex);
  addMatches(HEX_PLAIN_CANDIDATE, decodeHex);
  addMatches(PERCENT_CANDIDATE, decodePercent);
  return candidates;
}

function isInstructionLike(decoded, rule, ruleSet, rulesById) {
  const config = rule.config || {};
  const lower = decoded.toLowerCase();

  if (Array.isArray(config.suspiciousTerms)) {
    for (const term of config.suspiciousTerms) {
      if (typeof term === 'string' && term.trim() && lower.includes(term.toLowerCase())) return true;
    }
  }

  if (Array.isArray(config.instructionRuleIds)) {
    for (const id of config.instructionRuleIds) {
      const referenced = rulesById.get(id);
      if (!referenced) continue;
      for (const pattern of rulePatterns(referenced)) {
        const expression = compileRegex(pattern, referenced.flags, false);
        if (expression.test(decoded)) return true;
      }
    }
  }

  return false;
}

function addEncodedFindings(text, rule, ruleSet, rulesById, addFinding) {
  const config = rule.config || {};
  for (const candidate of collectEncodedCandidates(text, config)) {
    if (isInstructionLike(candidate.decoded, rule, ruleSet, rulesById)) {
      addFinding(rule, candidate.start, candidate.end);
    }
  }
}

function chooseFindings(candidates) {
  const seen = new Set();
  const unique = [];
  for (const finding of candidates) {
    const key = `${finding.ruleId}\u0000${finding.start}\u0000${finding.end}`;
    if (seen.has(key)) continue;
    seen.add(key);
    unique.push(finding);
  }

  // Higher weight wins an overlap. If weights tie, the longer piece of text
  // wins. If both tie, the rule that comes first in the data file wins.
  const byPriority = [...unique].sort((a, b) => (
    b.weight - a.weight
    || (b.end - b.start) - (a.end - a.start)
    || a.start - b.start
    || a._order - b._order
  ));

  const chosen = [];
  for (const finding of byPriority) {
    const overlaps = chosen.some((other) => finding.start < other.end && finding.end > other.start);
    if (!overlaps) chosen.push(finding);
  }

  chosen.sort((a, b) => a.start - b.start || a.end - b.end || a._order - b._order);
  return chosen.map(({ _order, ...finding }) => finding);
}

function scoreFindings(findings, ruleSet) {
  const levels = [...ruleSet.risk.levels].sort((a, b) => b.minScore - a.minScore);
  const addPerExtra = Number.isFinite(ruleSet.risk.addPerExtraFinding) ? ruleSet.risk.addPerExtraFinding : 0;

  let score = 0;
  if (findings.length > 0) {
    const highest = Math.max(...findings.map((finding) => finding.weight));
    score = Math.min(100, Math.round(highest + addPerExtra * (findings.length - 1)));
  }

  const level = levels.find((candidate) => score >= candidate.minScore) || levels[levels.length - 1];
  return {
    level: level.id,
    label: level.label,
    message: level.message,
    score,
    findingCount: findings.length,
  };
}

function scanWithRules(text, ruleSet) {
  const findings = [];
  const rulesById = new Map(ruleSet.rules.map((rule) => [rule.id, rule]));
  let order = 0;

  const addFinding = (rule, start, end) => {
    if (!Number.isFinite(start) || !Number.isFinite(end) || start < 0 || end > text.length || end <= start) return;
    findings.push(makeFinding(rule, start, end, text, ruleSet, order));
    order += 1;
  };

  for (const rule of ruleSet.rules) {
    if (rule.detector === 'regex' || rule.detector === 'invisible') {
      addRegexFindings(text, rule, addFinding);
    } else if (rule.detector === 'card') {
      addCardFindings(text, rule, addFinding);
    } else if (rule.detector === 'encoded_payload') {
      addEncodedFindings(text, rule, ruleSet, rulesById, addFinding);
    }
  }

  const chosen = chooseFindings(findings);
  const byCategory = {};
  for (const category of Object.keys(ruleSet.categories)) byCategory[category] = 0;
  for (const finding of chosen) byCategory[finding.category] = (byCategory[finding.category] || 0) + 1;

  return {
    risk: scoreFindings(chosen, ruleSet),
    findings: chosen,
    counts: {
      total: chosen.length,
      byCategory,
      cleanable: chosen.filter((finding) => finding.clean === 'remove' || finding.clean === 'mask').length,
      needsManualEdit: chosen.filter((finding) => finding.clean === 'none').length,
    },
  };
}

/**
 * Scan text with a rule set. Returns the risk level, the findings (with the
 * exact piece of text behind each one), and simple counts.
 */
export function scanText(text, ruleSet) {
  validateRules(ruleSet);
  const source = typeof text === 'string' ? text : String(text ?? '');
  return scanWithRules(source, ruleSet);
}

/**
 * Build a clean copy of the text from the findings of a scan. This never
 * changes the input string. "remove" findings are cut out, "mask" findings
 * are replaced, and "none" findings stay as they are.
 */
export function cleanText(text, findings) {
  const source = typeof text === 'string' ? text : String(text ?? '');
  if (!Array.isArray(findings) || findings.length === 0) {
    return { text: source, changed: false, cleanedCount: 0, removedCount: 0, maskedCount: 0, keptCount: 0, actions: [] };
  }

  const keptCount = findings.filter((finding) => !finding || (finding.clean !== 'remove' && finding.clean !== 'mask')).length;
  const ordered = findings
    .filter((finding) => finding && (finding.clean === 'remove' || finding.clean === 'mask'))
    .map((finding) => ({
      ...finding,
      start: Math.max(0, Math.min(source.length, finding.start)),
      end: Math.max(0, Math.min(source.length, finding.end)),
    }))
    .sort((a, b) => a.start - b.start || a.end - b.end);

  let output = '';
  let cursor = 0;
  const actions = [];

  for (const finding of ordered) {
    if (finding.end <= finding.start || finding.start < cursor) continue;
    const original = source.slice(finding.start, finding.end);

    if (finding.clean === 'remove') {
      output += source.slice(cursor, finding.start);
      cursor = finding.end;

      // Tidy only the edge of a removal: swallow spaces after it, and drop a
      // newline when the removal leaves an empty line at the start of a line.
      while (cursor < source.length && (source[cursor] === ' ' || source[cursor] === '\t')) cursor += 1;
      const atLineStart = output.length === 0 || output.endsWith('\n');
      if (atLineStart && source[cursor] === '\r' && source[cursor + 1] === '\n') {
        cursor += 2;
      } else if (atLineStart && source[cursor] === '\n') {
        cursor += 1;
      }

      actions.push({ ruleId: finding.ruleId, action: 'remove', from: original, to: '' });
    } else {
      const replacement = typeof finding.replacement === 'string' && finding.replacement.length > 0
        ? finding.replacement
        : '[masked]';
      output += source.slice(cursor, finding.start) + replacement;
      cursor = finding.end;
      actions.push({ ruleId: finding.ruleId, action: 'mask', from: original, to: replacement });
    }
  }

  output += source.slice(cursor);
  if (output !== source) output = output.replace(/[ \t]+$/gm, '');

  return {
    text: output,
    changed: output !== source,
    cleanedCount: actions.length,
    removedCount: actions.filter((action) => action.action === 'remove').length,
    maskedCount: actions.filter((action) => action.action === 'mask').length,
    keptCount,
    actions,
  };
}

/**
 * Validate the rule set once, then reuse it for many checks.
 */
export function createScanner(ruleSet) {
  validateRules(ruleSet);
  return {
    rules: ruleSet,
    scan(text) {
      const source = typeof text === 'string' ? text : String(text ?? '');
      return scanWithRules(source, ruleSet);
    },
    clean(text, findings) {
      return cleanText(text, findings);
    },
  };
}
