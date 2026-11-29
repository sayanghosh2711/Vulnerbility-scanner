#!/usr/bin/env node
// JS/TS front end: lowers the TypeScript compiler AST into the shared IR (engine/ir.py).
// stdin: {"root": "<abs dir>", "files": ["rel/path.ts", ...]}   stdout: JSON array of modules.
'use strict'
const fs = require('fs')
const path = require('path')

function tsCandidates () {
  const c = []
  if (process.env.CXSAST_TS_PATH) c.push(process.env.CXSAST_TS_PATH)
  c.push('typescript')
  for (const p of (process.env.NODE_PATH || '').split(path.delimiter)) if (p) c.push(path.join(p, 'typescript'))
  for (const cmd of ['npm root -g', 'npm.cmd root -g']) {
    try {
      const root = require('child_process').execSync(cmd, { stdio: ['ignore', 'pipe', 'ignore'], windowsHide: true, timeout: 20000 }).toString().trim()
      if (root) { c.push(path.join(root, 'typescript')); break }
    } catch (_) {}
  }
  if (process.env.APPDATA) c.push(path.join(process.env.APPDATA, 'npm', 'node_modules', 'typescript'))
  const nodeDir = path.dirname(process.execPath)
  c.push(path.join(nodeDir, 'node_modules', 'typescript'), path.join(nodeDir, '..', 'lib', 'node_modules', 'typescript'))
  return [...new Set(c)]
}

function usable (ts) {
  // TypeScript 7 (the native Go port) does not ship the classic JS compiler API this front end needs.
  try {
    const sf = ts.createSourceFile('probe.ts', 'const a: number = f(`x${1}`)', ts.ScriptTarget.ES2022, true, ts.ScriptKind.TS)
    return sf.statements.length === 1 && typeof ts.forEachChild === 'function' && typeof ts.isIdentifier === 'function'
  } catch (_) {
    return false
  }
}

function loadTs () {
  const tried = []
  for (const c of tsCandidates()) {
    let ts
    try { ts = require(c) } catch (e) { tried.push(c + ' (not found)'); continue }
    if (usable(ts)) return ts
    tried.push(c + ' (version ' + (ts && ts.version) + ' has no compatible compiler API)')
  }
  process.stderr.write('cxsast: no usable TypeScript compiler. cxsast-lite needs TypeScript 5.x or 6.x ' +
    '(TypeScript 7 lacks the JS compiler API). In the cxsast-lite folder run `npm install` (uses package.json) or ' +
    '`npm install typescript@5`, or set CXSAST_TS_PATH. Tried: ' + tried.join(' ; ') + '\n')
  process.exit(3)
}
const ts = loadTs()

function moduleId (rel) { return rel.replace(/\\/g, '/').replace(/\.(d\.)?(tsx?|jsx?|mjs|cjs)$/, '').replace(/\/index$/, '') }

function resolveSpec (fromRel, spec) {
  if (spec.startsWith('.')) {
    const dir = path.posix.dirname(fromRel.replace(/\\/g, '/'))
    return path.posix.normalize(path.posix.join(dir, spec)).replace(/\.(tsx?|jsx?)$/, '').replace(/\/index$/, '')
  }
  return spec.replace(/^node:/, '')
}

function lower (rel, text) {
  const kind = /\.tsx$/.test(rel) ? ts.ScriptKind.TSX : /\.jsx$/.test(rel) ? ts.ScriptKind.JSX : /\.m?js$|\.cjs$/.test(rel) ? ts.ScriptKind.JS : ts.ScriptKind.TS
  const sf = ts.createSourceFile(rel, text, ts.ScriptTarget.ES2022, true, kind)
  const mod = { path: rel, lang: 'js', module: moduleId(rel), imports: {}, functions: [], classes: {}, body: [], routes: [], lines: text.split(/\r?\n/) }
  const ln = (n) => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
  const E = (k, n, o) => Object.assign({ k, line: typeof n === 'number' ? n : ln(n) }, o)
  const lit = (v, n, t = 'str') => E('lit', n, { v, t })
  const strish = (e) => (e.k === 'lit' && e.t === 'str') || e.k === 'str'
  const unwrap = (n) => {
    while (n && (ts.isParenthesizedExpression(n) || ts.isAsExpression(n) || ts.isNonNullExpression(n) ||
      ts.isTypeAssertionExpression(n) || ts.isAwaitExpression(n) || (ts.isSatisfiesExpression && ts.isSatisfiesExpression(n)))) n = n.expression
    return n
  }
  const propName = (name) => {
    if (!name) return null
    if (ts.isIdentifier(name) || ts.isPrivateIdentifier(name)) return name.text
    if (ts.isStringLiteral(name) || ts.isNumericLiteral(name)) return name.text
    return null
  }
  const BIN = ts.SyntaxKind
  const CMP = { [BIN.EqualsEqualsEqualsToken]: 'eq', [BIN.EqualsEqualsToken]: 'eq', [BIN.ExclamationEqualsEqualsToken]: 'ne', [BIN.ExclamationEqualsToken]: 'ne', [BIN.LessThanToken]: 'lt', [BIN.LessThanEqualsToken]: 'le', [BIN.GreaterThanToken]: 'gt', [BIN.GreaterThanEqualsToken]: 'ge', [BIN.InstanceOfKeyword]: 'instanceof', [BIN.InKeyword]: 'in' }
  const ASSIGN_OPS = new Set([BIN.PlusEqualsToken, BIN.MinusEqualsToken, BIN.BarBarEqualsToken, BIN.QuestionQuestionEqualsToken, BIN.AmpersandAmpersandEqualsToken])

  function expr (n, callback = false, parent = null) {
    if (!n) return lit(null, 0, 'none')
    n = unwrap(n)
    if (ts.isIdentifier(n)) return n.text === 'undefined' ? lit(null, n, 'none') : E('name', n, { id: n.text })
    if (n.kind === BIN.ThisKeyword) return E('name', n, { id: 'this' })
    if (n.kind === BIN.SuperKeyword) return E('name', n, { id: 'super' })
    if (ts.isPropertyAccessExpression(n)) return E('attr', n, { obj: expr(n.expression, false, parent), attr: n.name.text })
    if (ts.isElementAccessExpression(n)) return E('sub', n, { obj: expr(n.expression, false, parent), key: expr(n.argumentExpression, false, parent) })
    if (ts.isCallExpression(n) || ts.isNewExpression(n)) {
      const args = (n.arguments || []).map(a => expr(ts.isSpreadElement(a) ? a.expression : a, true, parent))
      return E('call', n, { func: expr(n.expression, false, parent), args, kw: {}, new: ts.isNewExpression(n) })
    }
    if (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)) return lit(n.text, n)
    if (ts.isNumericLiteral(n)) return lit(Number(n.text), n, 'num')
    if (n.kind === BIN.TrueKeyword || n.kind === BIN.FalseKeyword) return lit(n.kind === BIN.TrueKeyword, n, 'bool')
    if (n.kind === BIN.NullKeyword) return lit(null, n, 'none')
    if (ts.isRegularExpressionLiteral(n)) return lit(n.text, n, 'regex')
    if (ts.isTemplateExpression(n)) {
      const parts = [lit(n.head.text, n)]
      for (const s of n.templateSpans) { parts.push(expr(s.expression, false, parent)); parts.push(lit(s.literal.text, s.literal)) }
      return E('str', n, { op: 'template', parts })
    }
    if (ts.isBinaryExpression(n)) {
      const op = n.operatorToken.kind
      if (op === BIN.PlusToken) {
        const l = expr(n.left, false, parent); const r = expr(n.right, false, parent)
        if (strish(l) || strish(r)) {
          const parts = []
          for (const s of [l, r]) { if (s.k === 'str' && s.op === 'concat') parts.push(...s.parts); else parts.push(s) }
          return E('str', n, { op: 'concat', parts })
        }
        return E('bin', n, { op: '+', l, r })
      }
      if (CMP[op]) return E('cmp', n, { ops: [CMP[op]], l: expr(n.left, false, parent), rs: [expr(n.right, false, parent)] })
      if (op === BIN.AmpersandAmpersandToken || op === BIN.BarBarToken || op === BIN.QuestionQuestionToken) {
        return E('boolop', n, { op: op === BIN.AmpersandAmpersandToken ? 'and' : 'or', vals: [expr(n.left, false, parent), expr(n.right, false, parent)] })
      }
      if (op === BIN.CommaToken) return expr(n.right, false, parent)
      return E('bin', n, { op: ts.tokenToString(op) || String(op), l: expr(n.left, false, parent), r: expr(n.right, false, parent) })
    }
    if (ts.isPrefixUnaryExpression(n)) {
      const v = expr(n.operand, false, parent)
      return n.operator === BIN.ExclamationToken ? E('not', n, { v }) : E('other', n, { ch: [v] })
    }
    if (ts.isConditionalExpression(n)) return E('ifexp', n, { test: expr(n.condition, false, parent), body: expr(n.whenTrue, false, parent), orelse: expr(n.whenFalse, false, parent) })
    if (ts.isArrayLiteralExpression(n)) return E('coll', n, { t: 'list', items: n.elements.map(x => expr(ts.isSpreadElement(x) ? x.expression : x, false, parent)), keys: [] })
    if (ts.isObjectLiteralExpression(n)) {
      const items = []; const keys = []
      for (const p of n.properties) {
        if (ts.isPropertyAssignment(p)) {
          const nm = propName(p.name)
          keys.push(nm !== null ? lit(nm, p) : (ts.isComputedPropertyName(p.name) ? expr(p.name.expression, false, parent) : null))
          items.push(expr(p.initializer, false, parent))
        } else if (ts.isShorthandPropertyAssignment(p)) {
          keys.push(lit(p.name.text, p)); items.push(E('name', p, { id: p.name.text }))
        } else if (ts.isSpreadAssignment(p)) {
          keys.push(null); items.push(expr(p.expression, false, parent))
        } else if (ts.isMethodDeclaration(p)) {
          keys.push(lit(propName(p.name), p)); items.push(E('func', p, { fn: func(p, parent, false, null) }))
        }
      }
      return E('coll', n, { t: 'object', items, keys })
    }
    if (ts.isArrowFunction(n) || ts.isFunctionExpression(n)) return E('func', n, { fn: func(n, parent, callback, null) })
    if (ts.isSpreadElement(n)) return expr(n.expression, false, parent)
    if (ts.isTaggedTemplateExpression(n)) return E('other', n, { ch: [expr(n.tag, false, parent), expr(n.template, false, parent)] })
    const ch = []
    ts.forEachChild(n, c => { if (ts.isExpression(c)) ch.push(expr(c, false, parent)) })
    return E('other', n, { ch })
  }

  function target (n, parent) {
    n = unwrap(n)
    if (ts.isIdentifier(n)) return E('name', n, { id: n.text })
    if (ts.isObjectBindingPattern(n) || ts.isObjectLiteralExpression(n)) {
      const elts = []; let rest = null
      for (const el of (n.elements || n.properties)) {
        if (ts.isBindingElement(el)) {
          if (el.dotDotDotToken) { rest = target(el.name, parent); continue }
          const key = propName(el.propertyName || el.name)
          elts.push({ key, index: null, target: target(el.name, parent), default: el.initializer ? expr(el.initializer, false, parent) : null })
        } else if (ts.isShorthandPropertyAssignment(el)) {
          elts.push({ key: el.name.text, index: null, target: E('name', el, { id: el.name.text }), default: el.objectAssignmentInitializer ? expr(el.objectAssignmentInitializer, false, parent) : null })
        } else if (ts.isPropertyAssignment(el)) {
          elts.push({ key: propName(el.name), index: null, target: target(el.initializer, parent), default: null })
        } else if (ts.isSpreadAssignment(el)) {
          rest = target(el.expression, parent)
        }
      }
      return E('pattern', n, { elts, rest })
    }
    if (ts.isArrayBindingPattern(n) || ts.isArrayLiteralExpression(n)) {
      const elts = []; let rest = null
      n.elements.forEach((el, i) => {
        if (ts.isOmittedExpression(el)) return
        if (ts.isBindingElement(el)) {
          if (el.dotDotDotToken) { rest = target(el.name, parent); return }
          elts.push({ key: null, index: i, target: target(el.name, parent), default: el.initializer ? expr(el.initializer, false, parent) : null })
        } else if (ts.isSpreadElement(el)) {
          rest = target(el.expression, parent)
        } else {
          elts.push({ key: null, index: i, target: target(el, parent), default: null })
        }
      })
      return E('pattern', n, { elts, rest })
    }
    if (ts.isBinaryExpression(n) && n.operatorToken.kind === BIN.EqualsToken) return target(n.left, parent)
    return expr(n, false, parent)
  }

  function stmts (list, parent) { const out = []; for (const s of list || []) out.push(...stmt(s, parent)); return out }
  function block (s, parent) { return !s ? [] : ts.isBlock(s) ? stmts(s.statements, parent) : stmt(s, parent) }

  function stmt (s, parent) {
    if (ts.isImportDeclaration(s)) {
      const spec = resolveSpec(rel, s.moduleSpecifier.text)
      const c = s.importClause
      if (c) {
        if (c.name) mod.imports[c.name.text] = { module: spec, name: 'default' }
        const nb = c.namedBindings
        if (nb && ts.isNamespaceImport(nb)) mod.imports[nb.name.text] = { module: spec, name: null }
        if (nb && ts.isNamedImports(nb)) for (const el of nb.elements) mod.imports[el.name.text] = { module: spec, name: (el.propertyName || el.name).text }
      }
      return []
    }
    if (ts.isVariableStatement(s)) {
      const out = []
      for (const d of s.declarationList.declarations) {
        if (!d.initializer) continue
        const t = target(d.name, parent)
        const value = expr(d.initializer, false, parent)
        // `const x = require('m')` behaves like an import
        if (t.k === 'name' && value.k === 'call' && value.func.k === 'name' && value.func.id === 'require' && value.args[0] && value.args[0].t === 'str') {
          mod.imports[t.id] = { module: resolveSpec(rel, value.args[0].v), name: null }
          continue
        }
        out.push(E('assign', s, { targets: [t], value, aug: false, ann: d.type ? d.type.getText(sf) : '' }))
      }
      return out
    }
    if (ts.isExpressionStatement(s)) {
      const e = unwrap(s.expression)
      if (ts.isBinaryExpression(e) && (e.operatorToken.kind === BIN.EqualsToken || ASSIGN_OPS.has(e.operatorToken.kind))) {
        const aug = e.operatorToken.kind !== BIN.EqualsToken
        let value = expr(e.right, false, parent)
        if (aug) value = E('bin', e, { op: '+', l: expr(e.left, false, parent), r: value })
        return [E('assign', s, { targets: [target(e.left, parent)], value, aug })]
      }
      return [E('expr', s, { value: expr(e, false, parent) })]
    }
    if (ts.isReturnStatement(s)) return [E('ret', s, { value: s.expression ? expr(s.expression, false, parent) : null })]
    if (ts.isIfStatement(s)) return [E('if', s, { test: expr(s.expression, false, parent), body: block(s.thenStatement, parent), orelse: block(s.elseStatement, parent) })]
    if (ts.isForOfStatement(s) || ts.isForInStatement(s)) {
      const init = s.initializer
      const tgt = ts.isVariableDeclarationList(init) ? target(init.declarations[0].name, parent) : target(init, parent)
      return [E('loop', s, { target: tgt, iter: expr(s.expression, false, parent), body: block(s.statement, parent) })]
    }
    if (ts.isForStatement(s) || ts.isWhileStatement(s) || ts.isDoStatement(s)) {
      const pre = []
      if (ts.isForStatement(s) && s.initializer && ts.isVariableDeclarationList(s.initializer)) {
        for (const d of s.initializer.declarations) if (d.initializer) pre.push(E('assign', d, { targets: [target(d.name, parent)], value: expr(d.initializer, false, parent), aug: false }))
      }
      const cond = ts.isForStatement(s) ? s.condition : s.expression
      return [...pre, E('loop', s, { target: null, iter: cond ? expr(cond, false, parent) : null, body: block(s.statement, parent) })]
    }
    if (ts.isTryStatement(s)) return [E('try', s, { body: block(s.tryBlock, parent), handlers: s.catchClause ? [block(s.catchClause.block, parent)] : [], final: block(s.finallyBlock, parent) })]
    if (ts.isBlock(s)) return stmts(s.statements, parent)
    if (ts.isThrowStatement(s)) return [E('raise', s, {})]
    if (ts.isFunctionDeclaration(s)) return [E('def', s, { fn: func(s, parent, false, null) })]
    if (ts.isClassDeclaration(s)) { klass(s, parent); return [] }
    if (ts.isSwitchStatement(s)) {
      const body = []
      for (const c of s.caseBlock.clauses) body.push(...stmts(c.statements, parent))
      return [E('if', s, { test: expr(s.expression, false, parent), body, orelse: [] })]
    }
    if (ts.isExportAssignment(s)) return [E('expr', s, { value: expr(s.expression, false, parent) })]
    if (ts.isLabeledStatement(s)) return stmt(s.statement, parent)
    return []
  }

  function decorators (n) {
    const ds = (ts.getDecorators ? ts.getDecorators(n) : n.decorators) || []
    return ds.map(d => expr(d.expression))
  }

  function klass (c, parent) {
    const name = c.name ? c.name.text : '<anon>'
    const fields = {}
    for (const m of c.members) {
      if (ts.isPropertyDeclaration(m) && m.type && propName(m.name)) fields[propName(m.name)] = m.type.getText(sf)
      if (ts.isConstructorDeclaration(m)) {
        for (const p of m.parameters) {
          const mods = ts.getModifiers ? (ts.getModifiers(p) || []) : (p.modifiers || [])
          if (mods.length && ts.isIdentifier(p.name)) fields[p.name.text] = p.type ? p.type.getText(sf) : ''
        }
      }
    }
    const heritage = []
    for (const h of c.heritageClauses || []) for (const t of h.types) heritage.push(t.expression.getText(sf))
    mod.classes[name] = { bases: heritage, fields, line: ln(c), decorators: decorators(c) }
    for (const m of c.members) {
      if (ts.isMethodDeclaration(m) || ts.isConstructorDeclaration(m)) func(m, parent, false, name)
      if (ts.isPropertyDeclaration(m) && m.initializer && (ts.isArrowFunction(m.initializer) || ts.isFunctionExpression(m.initializer))) func(m.initializer, parent, false, name, propName(m.name))
    }
  }

  function func (f, parent, callback, cls, forcedName) {
    const idx = mod.functions.length
    let name = forcedName || (f.name && propName(f.name)) || (ts.isConstructorDeclaration(f) ? 'constructor' : '<anon>')
    const rec = { name, qual: `${mod.module}.${cls ? cls + '.' : ''}${name}`, params: [], decorators: decorators(f), body: [], line: ln(f), end_line: sf.getLineAndCharacterOfPosition(f.getEnd()).line + 1, is_async: !!(f.modifiers || []).some(m => m.kind === BIN.AsyncKeyword), parent, callback, cls }
    mod.functions.push(rec)
    for (const p of f.parameters || []) {
      const ann = p.type ? p.type.getText(sf) : ''
      if (ts.isIdentifier(p.name)) rec.params.push({ name: p.name.text, pattern: null, ann, default: p.initializer ? expr(p.initializer, false, idx) : null })
      else rec.params.push({ name: null, pattern: target(p.name, idx), ann, default: null })
    }
    if (f.body) rec.body = ts.isBlock(f.body) ? stmts(f.body.statements, idx) : [E('ret', f.body, { value: expr(f.body, false, idx) })]
    return idx
  }

  mod.body = stmts(sf.statements, null)
  // exported function declarations / variable statements are already in body; record export names
  return mod
}

function main () {
  if (process.argv.includes('--version')) { process.stdout.write(JSON.stringify({ typescript: ts.version, node: process.version })); return }
  const input = JSON.parse(fs.readFileSync(0, 'utf8'))
  const out = []
  for (const rel of input.files) {
    try {
      out.push(lower(rel, fs.readFileSync(path.join(input.root, rel), 'utf8')))
    } catch (e) {
      out.push({ path: rel, error: String(e && e.stack || e) })
    }
  }
  process.stdout.write(JSON.stringify(out))
}
main()
