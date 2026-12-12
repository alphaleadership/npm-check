import { describe, it, expect } from 'vitest';
import { buildIssueBody, buildIssueTitle } from '../src/lib/notifications.ts';

describe('buildIssueBody', () => {
  it('inclut score, règles, env vars, lien npm et contenu échappé', () => {
    const body = buildIssueBody({
      packageName: '@evil/pkg',
      packageVersion: '1.0.0',
      scriptType: 'postinstall',
      scriptContent: 'cat ~/.npmrc ``` rm -rf /',
      suspicionScore: 22,
      publishDate: '2026-12-12T00:00:00Z',
      author: 'evilauthor',
      matches: ['npm token theft (+12)', 'destructive rm (+6)'],
      envVars: ['HOME'],
    });
    expect(body).toContain('**Suspicion score:** **22**');
    expect(body).toContain('npm token theft (+12)');
    expect(body).toContain('npmjs.com/package/');
    expect(body).toContain('evilauthor');
    expect(body).toContain('HOME');
    expect(body).not.toContain('``` rm'); // backticks échappés
  });

  it('titre changed vs added', () => {
    expect(buildIssueTitle({ packageName: 'x', packageVersion: '1', scriptType: 'preinstall', scriptContent: '', suspicionScore: 10, previousScriptContent: 'a' })).toContain('changed');
    expect(buildIssueTitle({ packageName: 'x', packageVersion: '1', scriptType: 'preinstall', scriptContent: '', suspicionScore: 10 })).toContain('New');
  });
});
