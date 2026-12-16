import ts from 'typescript';
import { isServerAction, validationType } from '../analyzer/actions.js';
import type { Finding } from '../model.js';

export interface RepairOptions {
  guardsModule: string;
  baseDirectory?: string;
  allowedHosts?: readonly string[];
  executable?: { file: string; args: readonly string[] };
}

export interface Edit {
  start: number;
  end: number;
  replacement: string;
}

const SAFE_TOKEN = /^[A-Za-z0-9_./:=+-]+$/;

function parseStaticTemplateCommand(first: ts.TemplateExpression): { file: string; args: string[]; input: ts.Expression } | undefined {
  if (first.templateSpans.length !== 1 || first.templateSpans[0].literal.text !== '') return undefined;
  const head = first.head.text;
  if (!head.endsWith(' ')) return undefined;
  const parts = head.trim().split(/\s+/).filter(Boolean);
  if (!parts.length || !parts.every(token => SAFE_TOKEN.test(token))) return undefined;
  return { file: parts[0], args: parts.slice(1), input: first.templateSpans[0].expression };
}

export function applyEdits(input: string, edits: readonly Edit[]): string {
  let result = input;
  let boundary = input.length;
  for (const { start, end, replacement } of [...edits].sort((a, b) => b.start - a.start || b.end - a.end)) {
    if (!Number.isInteger(start) || !Number.isInteger(end) || start < 0 || end < start || end > boundary) {
      throw new Error('Invalid or overlapping edit');
    }
    result = result.slice(0, start) + replacement + result.slice(end);
    boundary = start;
  }
  return result;
}

export function synthesize(input: string, finding: Finding, options: RepairOptions, reserved: readonly string[] = []): Edit[] {
  const source = ts.createSourceFile(finding.sink.file, input, ts.ScriptTarget.Latest, true);
  const identifiers = new Set<string>(reserved);
  let target: ts.Node | undefined;
  function scan(node: ts.Node) {
    if (node.getStart(source) === finding.sink.start && node.end === finding.sink.end) target = node;
    if (ts.isIdentifier(node)) identifiers.add(node.text);
    ts.forEachChild(node, scan);
  }
  scan(source);
  if (!target) return [];
  const f = ts.factory;
  const printer = ts.createPrinter();
  if (finding.ruleId === 'PF007' && ts.isParameter(target) && ts.isIdentifier(target.name) &&
      ts.isFunctionLike(target.parent) && isServerAction(target.parent)) {
    const body = target.parent.body;
    function guard(input: ts.ParameterDeclaration): ts.IfStatement | undefined {
      const type = validationType(input);
      if (!type || !ts.isIdentifier(input.name)) return undefined;
      const parameter = f.createIdentifier(input.name.text);
      const invalid = type === 'FormData'
        ? f.createPrefixUnaryExpression(ts.SyntaxKind.ExclamationToken, f.createParenthesizedExpression(
          f.createBinaryExpression(parameter, ts.SyntaxKind.InstanceOfKeyword,
            f.createPropertyAccessExpression(f.createIdentifier('globalThis'), 'FormData'))))
        : f.createBinaryExpression(f.createTypeOfExpression(parameter), ts.SyntaxKind.ExclamationEqualsEqualsToken,
          f.createStringLiteral(type));
      return f.createIfStatement(invalid,
        f.createBlock([f.createThrowStatement(f.createNewExpression(
          f.createPropertyAccessExpression(f.createIdentifier('globalThis'), 'TypeError'), undefined,
          [f.createStringLiteral('Invalid Server Action input')]))], true));
    }
    const validation = guard(target);
    if (!validation) return [];
    const print = (node: ts.Node) => printer.printNode(ts.EmitHint.Unspecified, node, source);
    if (!ts.isBlock(body)) {
      const guards = target.parent.parameters.map(guard).filter(node => node !== undefined);
      return [
        { start: body.getStart(source), end: body.getStart(source),
          replacement: '{\n' + guards.map(print).join('\n') + '\nreturn ' },
        { start: body.getEnd(), end: body.getEnd(), replacement: ';\n}' },
      ];
    }
    const first = body.statements.find(statement =>
      !ts.isExpressionStatement(statement) || !ts.isStringLiteral(statement.expression));
    const start = first?.getStart(source) ?? body.end - 1;
    return [{ start, end: start, replacement: print(validation) + '\n' }];
  }
  let helper: string;
  let module: string;
  let make: (callee: ts.Expression) => ts.Expression;
  if (finding.ruleId === 'PF005' && ts.isBinaryExpression(target) &&
      target.operatorToken.kind === ts.SyntaxKind.EqualsToken && ts.isElementAccessExpression(target.left)) {
    const args = [target.left.expression, target.left.argumentExpression, target.right];
    helper = 'safeWrite';
    module = options.guardsModule;
    make = alias => f.createCallExpression(alias, undefined, args);
  } else if (ts.isCallExpression(target) && target.arguments.length && !target.arguments.some(ts.isSpreadElement)) {
    const call = target;
    const [first, ...rest] = call.arguments;
    const update = (...args: ts.Expression[]) => f.updateCallExpression(call, call.expression, call.typeArguments, args);
    if ((finding.ruleId === 'PF002' || finding.ruleId === 'PF010') && options.baseDirectory !== undefined) {
      helper = 'safePath';
      module = options.guardsModule;
      make = alias => update(f.createCallExpression(alias, undefined, [f.createStringLiteral(options.baseDirectory!), first]), ...rest);
    } else if (options.allowedHosts?.length &&
      ((finding.ruleId === 'PF003' && !rest.length) || ((finding.ruleId === 'PF008' || finding.ruleId === 'PF011') && rest.length <= 1))) {
      helper = 'safeUrl';
      module = options.guardsModule;
      make = alias => update(f.createCallExpression(alias, undefined,
        [first, f.createArrayLiteralExpression(options.allowedHosts!.map(host => f.createStringLiteral(host)))]),
        f.createObjectLiteralExpression([
          ...(rest.length ? [f.createSpreadAssignment(rest[0])] : []),
          f.createPropertyAssignment('redirect', f.createStringLiteral('error')),
        ]));
    } else if ((finding.ruleId === 'PF001' || finding.ruleId === 'PF009') && rest.length <= 1 &&
               (!rest.length || ts.isArrowFunction(rest[0]) || ts.isFunctionExpression(rest[0]))) {
      const sync = finding.sink.message.endsWith('.execSync') || /\bexecSync\b/.test(call.expression.getText(source));
      if (sync && rest.length) return [];
      let file: string;
      let args: readonly string[];
      let dataArg: ts.Expression = first;
      if (options.executable) {
        ({ file, args } = options.executable);
        if (ts.isTemplateExpression(first)) {
          const fullPrefix = [file, ...args].join(' ') + ' ';
          if (first.templateSpans.length !== 1 || first.templateSpans[0].literal.text !== '' ||
              (first.head.text !== file + ' ' && first.head.text !== fullPrefix)) return [];
          dataArg = first.templateSpans[0].expression;
        }
      } else if (finding.ruleId === 'PF009' && ts.isTemplateExpression(first)) {
        const parsed = parseStaticTemplateCommand(first);
        if (!parsed) return [];
        file = parsed.file;
        args = parsed.args;
        dataArg = parsed.input;
      } else {
        return [];
      }
      helper = sync ? 'execFileSync' : 'execFile';
      module = 'node:child_process';
      const fixed = [...args, '--'].map(arg => f.createStringLiteral(arg));
      make = callee => f.createCallExpression(callee, undefined, [
        f.createStringLiteral(file),
        f.createArrayLiteralExpression([...fixed, dataArg]),
        f.createObjectLiteralExpression([f.createPropertyAssignment('shell', f.createFalse())]),
        ...rest,
      ]);
    } else return [];
  } else return [];

  if (!module) return [];
  if (/\.c[jt]s$/.test(source.fileName)) {
    const requireCall = f.createCallExpression(f.createIdentifier('require'), undefined, [f.createStringLiteral(module)]);
    const callee = f.createPropertyAccessExpression(requireCall, helper);
    return [{ start: target.getStart(source), end: target.end, replacement: printer.printNode(ts.EmitHint.Expression, make(callee), source) }];
  }
  let suffix = 0;
  while (identifiers.has('__patchforge' + suffix)) suffix++;
  const alias = f.createIdentifier('__patchforge' + suffix);
  const imported = f.createImportDeclaration(undefined, f.createImportClause(false, undefined,
    f.createNamedImports([f.createImportSpecifier(false, f.createIdentifier(helper), alias)])), f.createStringLiteral(module));
  const insertion = source.statements.find(statement =>
    !ts.isExpressionStatement(statement) || !ts.isStringLiteral(statement.expression))?.getStart(source) ?? source.end;
  return [
    { start: target.getStart(source), end: target.end, replacement: printer.printNode(ts.EmitHint.Expression, make(alias), source) },
    { start: insertion, end: insertion, replacement: printer.printNode(ts.EmitHint.Unspecified, imported, source) + '\n' },
  ];
}
