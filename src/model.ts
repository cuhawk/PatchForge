import ts from 'typescript';
import { readFileSync } from 'node:fs';
import { parse } from 'yaml';

export const SEVERITIES = ['low', 'medium', 'high', 'critical'] as const;
export type Severity = (typeof SEVERITIES)[number];

const RULE_SEVERITY: Record<string, Severity> = {
  PF001: 'critical',
  PF002: 'high',
  PF003: 'high',
  PF004: 'critical',
  PF005: 'high',
  PF006: 'medium',
  PF007: 'medium',
  PF008: 'high',
  PF009: 'critical',
  PF010: 'high',
  PF011: 'high',
  PF101: 'critical',
  PF102: 'high',
  PF103: 'high',
  PF104: 'low',
  PF105: 'critical',
  PF201: 'medium',
  PF202: 'medium',
  PF203: 'high',
  PF204: 'medium',
  PF205: 'high',
  PF206: 'critical',
};

export function isSeverity(value: string): value is Severity {
  return (SEVERITIES as readonly string[]).includes(value);
}

export function severityOf(ruleId: string): Severity {
  return RULE_SEVERITY[ruleId] ?? 'medium';
}

export function severityRank(severity: Severity): number {
  return SEVERITIES.indexOf(severity);
}

export function shouldFail(findings: readonly Finding[], threshold: Severity): boolean {
  const minimum = severityRank(threshold);
  return findings.some(finding => severityRank(severityOf(finding.ruleId)) >= minimum);
}

export interface Site {
  file: string;
  start: number;
  end: number;
  line: number;
  column: number;
  endLine: number;
  endColumn: number;
  message: string;
}

export interface Finding {
  ruleId: string;
  sink: Site;
  trace: Site[];
  confidence: number;
  fingerprintContext?: unknown;
}

export function site(node: ts.Node, message: string): Site {
  const file = node.getSourceFile();
  const start = node.getStart(file);
  const end = node.getEnd();
  const a = file.getLineAndCharacterOfPosition(start);
  const b = file.getLineAndCharacterOfPosition(end);
  return { file: file.fileName, start, end, line: a.line + 1, column: a.character + 1,
    endLine: b.line + 1, endColumn: b.character + 1, message };
}

export function structuralContext(node: ts.Node): unknown {
  function shape(current: ts.Node): unknown {
    if (ts.isIdentifier(current) || ts.isStringLiteralLike(current)) {
      return [current.kind, current.text];
    }
    const children = current.getChildren().filter(child => !ts.isJSDoc(child));
    return children.length ? [current.kind, ...children.map(shape)] :
      [current.kind, current.kind === ts.SyntaxKind.SyntaxList ? "" : current.getText()];
  }

  const owners: unknown[] = [];
  for (let parent = node.parent; parent && !ts.isSourceFile(parent); parent = parent.parent) {
    if (ts.isFunctionLike(parent) || ts.isVariableDeclaration(parent) || ts.isClassLike(parent)) {
      owners.push([parent.kind, parent.name && shape(parent.name)]);
    }
  }
  return [owners, shape(node)];
}

export function readRules<T>(name: string): T {
  const rules = parse(readFileSync(new URL('../rules/' + name, import.meta.url), 'utf8'));
  if (rules?.version !== 1) throw new Error('Unsupported rule version: ' + name);
  return rules as T;
}
