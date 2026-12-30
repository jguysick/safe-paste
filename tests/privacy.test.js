// @vitest-environment node
import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';

const read = (file) => fs.readFileSync(path.resolve(process.cwd(), file), 'utf8');

describe('Safe Paste no-network guarantee', () => {
  it('puts a strict connection policy in the page itself', () => {
    const html = read('index.html');
    const match = html.match(/http-equiv="Content-Security-Policy"\s+content="([^"]+)"/);

    expect(match).not.toBeNull();
    const policy = match[1];
    expect(policy).toContain("default-src 'none'");
    expect(policy).toContain("script-src 'self'");
    expect(policy).toContain("connect-src 'none'");
    expect(policy).toContain("form-action 'none'");
    expect(policy).not.toContain('http:');
    expect(policy).not.toContain('https:');
    expect(policy).not.toContain('unsafe-inline');
  });

  it('adds response headers that also block connections and framing', () => {
    const headers = read('public/_headers');

    expect(headers).toContain("default-src 'none'");
    expect(headers).toContain("connect-src 'none'");
    expect(headers).toContain("frame-ancestors 'none'");
    expect(headers).toContain('X-Content-Type-Options: nosniff');
    expect(headers).toContain('Referrer-Policy: no-referrer');
  });

  it('uses no network APIs in the page code, rule engine, or rule data', () => {
    const networkApis = [
      /\bfetch\s*\(/,
      /\bXMLHttpRequest\b/,
      /\bWebSocket\b/,
      /\bEventSource\b/,
      /\bsendBeacon\b/,
      /\bimportScripts\b/,
    ];

    for (const file of ['src/app.js', 'src/engine.js']) {
      const source = read(file);
      for (const pattern of networkApis) {
        expect(source, `${file} must not match ${pattern}`).not.toMatch(pattern);
      }
      expect(source).not.toMatch(/https?:\/\//);
    }

    const ruleData = read('src/rules.json');
    expect(ruleData).not.toMatch(/https?:\/\//);
    for (const pattern of networkApis) {
      expect(ruleData, `src/rules.json must not match ${pattern}`).not.toMatch(pattern);
    }
  });

  it('runs only one external module script and no inline script', () => {
    const html = read('index.html');
    const scripts = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)];

    expect(scripts).toHaveLength(1);
    expect(scripts[0][1]).toContain('type="module"');
    expect(scripts[0][1]).toContain('src="/src/app.js"');
    expect(scripts[0][2].trim()).toBe('');
  });
});
