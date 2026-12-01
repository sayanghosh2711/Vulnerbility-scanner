// Java front end for cxsast-lite: parses with javac's own parser (com.sun.source.tree) and prints the
// shared IR (engine/ir.py) as JSON. Run with the source launcher, no build step:
//
//     java JavaFrontend.java <root>  < file-list      (one path per line, relative to root)
//     java JavaFrontend.java --version
//
// Needs a JDK 11+ (the jdk.compiler module); a JRE alone cannot parse source.
import com.sun.source.tree.*;
import com.sun.source.util.JavacTask;
import com.sun.source.util.SourcePositions;
import com.sun.source.util.Trees;

import javax.tools.*;
import java.io.*;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

public class JavaFrontend {

    // ------------------------------------------------------------------ JSON
    static void json(StringBuilder sb, Object o) {
        if (o == null) { sb.append("null"); return; }
        if (o instanceof String) { str(sb, (String) o); return; }
        if (o instanceof Boolean || o instanceof Integer || o instanceof Long) { sb.append(o); return; }
        if (o instanceof Number) {
            double d = ((Number) o).doubleValue();
            sb.append(Double.isFinite(d) ? o.toString() : "null");
            return;
        }
        if (o instanceof Map) {
            sb.append('{');
            boolean first = true;
            for (Map.Entry<?, ?> e : ((Map<?, ?>) o).entrySet()) {
                if (!first) sb.append(',');
                first = false;
                str(sb, String.valueOf(e.getKey()));
                sb.append(':');
                json(sb, e.getValue());
            }
            sb.append('}');
            return;
        }
        if (o instanceof List) {
            sb.append('[');
            boolean first = true;
            for (Object x : (List<?>) o) {
                if (!first) sb.append(',');
                first = false;
                json(sb, x);
            }
            sb.append(']');
            return;
        }
        str(sb, o.toString());
    }

    static void str(StringBuilder sb, String s) {
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
                    else sb.append(c);
            }
        }
        sb.append('"');
    }

    static Map<String, Object> m(Object... kv) {
        Map<String, Object> map = new LinkedHashMap<>();
        for (int i = 0; i + 1 < kv.length; i += 2) map.put((String) kv[i], kv[i + 1]);
        return map;
    }

    // ------------------------------------------------------------------ per-file lowering
    static class Lower {
        final CompilationUnitTree cu;
        final SourcePositions sp;
        final LineMap lm;
        final String module;
        final Map<String, Object> imports = new LinkedHashMap<>();
        final List<Map<String, Object>> functions = new ArrayList<>();
        final Map<String, Object> classes = new LinkedHashMap<>();
        final List<Object> body = new ArrayList<>();

        Lower(CompilationUnitTree cu, SourcePositions sp, String module) {
            this.cu = cu;
            this.sp = sp;
            this.lm = cu.getLineMap();
            this.module = module;
        }

        int line(Tree t) {
            if (t == null) return 0;
            long p = sp.getStartPosition(cu, t);
            return p < 0 ? 0 : (int) lm.getLineNumber(p);
        }

        int endLine(Tree t) {
            long p = sp.getEndPosition(cu, t);
            return p < 0 ? line(t) : (int) lm.getLineNumber(p);
        }

        Map<String, Object> E(String k, Tree t, Object... kv) {
            Map<String, Object> e = m("k", k, "line", line(t));
            for (int i = 0; i + 1 < kv.length; i += 2) e.put((String) kv[i], kv[i + 1]);
            return e;
        }

        Map<String, Object> lit(Object v, String t, Tree at) { return E("lit", at, "v", v, "t", t); }

        static String typeText(Tree t) {
            if (t == null) return "var";
            String s = t.toString();
            s = s.replaceAll("@[\\w.]+(\\([^)]*\\))?\\s*", "");
            int lt = s.indexOf('<');
            if (lt >= 0) {
                int gt = s.lastIndexOf('>');
                s = s.substring(0, lt) + (gt >= 0 ? s.substring(gt + 1) : "");
            }
            return s.trim();
        }

        boolean strish(Map<String, Object> e) {
            return ("lit".equals(e.get("k")) && "str".equals(e.get("t"))) || "str".equals(e.get("k"));
        }

        // ---------------- top level
        void unit() {
            for (ImportTree it : cu.getImports()) {
                String qn = it.getQualifiedIdentifier().toString();
                if (qn.endsWith(".*")) continue;
                int dot = qn.lastIndexOf('.');
                String simple = qn.substring(dot + 1), prefix = dot > 0 ? qn.substring(0, dot) : "";
                imports.put(simple, m("module", prefix, "name", simple));
            }
            for (Tree t : cu.getTypeDecls()) if (t instanceof ClassTree) klass((ClassTree) t, null);
        }

        void klass(ClassTree c, Integer parent) {
            String name = c.getSimpleName().toString();
            if (name.isEmpty()) name = "<anon@" + line(c) + ">";
            List<Object> bases = new ArrayList<>();
            if (c.getExtendsClause() != null) bases.add(typeText(c.getExtendsClause()));
            for (Tree i : c.getImplementsClause()) bases.add(typeText(i));
            Map<String, Object> fields = new LinkedHashMap<>();
            List<Object> decos = new ArrayList<>();
            for (AnnotationTree a : c.getModifiers().getAnnotations()) decos.add(annotation(a, parent));
            classes.put(name, m("bases", bases, "fields", fields, "line", line(c), "decorators", decos));
            for (Tree member : c.getMembers()) {
                if (member instanceof VariableTree) {
                    VariableTree v = (VariableTree) member;
                    fields.put(v.getName().toString(), typeText(v.getType()));
                    if (v.getInitializer() != null) {
                        body.add(E("assign", v, "targets", List.of(E("name", v, "id", v.getName().toString())),
                                "value", ex(v.getInitializer(), parent, false), "aug", false,
                                "ann", typeText(v.getType())));
                    }
                } else if (member instanceof MethodTree) {
                    function((MethodTree) member, parent, name);
                } else if (member instanceof ClassTree) {
                    klass((ClassTree) member, parent);
                } else if (member instanceof BlockTree) {
                    Map<String, Object> rec = newFunction("<init-block>", name, parent, false, line(member), endLine(member));
                    int idx = (Integer) rec.get("_idx");
                    rec.remove("_idx");
                    rec.put("body", block((BlockTree) member, idx));
                }
            }
        }

        Map<String, Object> newFunction(String name, String cls, Integer parent, boolean callback, int line, int end) {
            int idx = functions.size();
            Map<String, Object> rec = m("name", name, "qual", module + "." + (cls != null ? cls + "." : "") + name,
                    "params", new ArrayList<>(), "decorators", new ArrayList<>(), "body", new ArrayList<>(),
                    "line", line, "end_line", end, "is_async", false, "parent", parent, "callback", callback,
                    "cls", cls);
            functions.add(rec);
            rec.put("_idx", idx);
            return rec;
        }

        int function(MethodTree mt, Integer parent, String cls) {
            String name = mt.getName().toString();
            if (name.equals("<init>")) name = "constructor";
            Map<String, Object> rec = newFunction(name, cls, parent, false, line(mt), endLine(mt));
            int idx = (Integer) rec.remove("_idx");
            List<Object> decos = new ArrayList<>();
            for (AnnotationTree a : mt.getModifiers().getAnnotations()) decos.add(annotation(a, parent));
            rec.put("decorators", decos);
            rec.put("params", params(mt.getParameters()));
            if (mt.getBody() != null) rec.put("body", block(mt.getBody(), idx));
            return idx;
        }

        List<Object> params(List<? extends VariableTree> ps) {
            List<Object> out = new ArrayList<>();
            for (VariableTree p : ps) {
                List<Object> annos = new ArrayList<>();
                for (AnnotationTree a : p.getModifiers().getAnnotations()) annos.add(typeText(a.getAnnotationType()));
                out.add(m("name", p.getName().toString(), "pattern", null, "ann", typeText(p.getType()),
                        "default", null, "annotations", annos));
            }
            return out;
        }

        Map<String, Object> annotation(AnnotationTree a, Integer parent) {
            Map<String, Object> func = ex((ExpressionTree) a.getAnnotationType(), parent, false);
            if (a.getArguments().isEmpty()) return func;
            List<Object> args = new ArrayList<>();
            Map<String, Object> kw = new LinkedHashMap<>();
            for (ExpressionTree arg : a.getArguments()) {
                if (arg instanceof AssignmentTree) {
                    AssignmentTree as = (AssignmentTree) arg;
                    String key = as.getVariable().toString();
                    Map<String, Object> v = ex(as.getExpression(), parent, false);
                    if (key.equals("value") || key.equals("path")) args.add(0, v);
                    kw.put(key, v);
                } else {
                    args.add(ex(arg, parent, false));
                }
            }
            return E("call", a, "func", func, "args", args, "kw", kw, "new", false);
        }

        // ---------------- statements
        List<Object> block(BlockTree b, Integer fn) {
            List<Object> out = new ArrayList<>();
            for (StatementTree s : b.getStatements()) out.addAll(st(s, fn));
            return out;
        }

        List<Object> st(StatementTree s, Integer fn) {
            if (s == null) return List.of();
            switch (s.getKind()) {
                case BLOCK: return block((BlockTree) s, fn);
                case VARIABLE: {
                    VariableTree v = (VariableTree) s;
                    Map<String, Object> value = v.getInitializer() != null ? ex(v.getInitializer(), fn, false)
                            : lit(null, "none", v);
                    return List.of(E("assign", v, "targets", List.of(E("name", v, "id", v.getName().toString())),
                            "value", value, "aug", false, "ann", typeText(v.getType())));
                }
                case EXPRESSION_STATEMENT: {
                    ExpressionTree e = ((ExpressionStatementTree) s).getExpression();
                    if (e instanceof AssignmentTree) {
                        AssignmentTree a = (AssignmentTree) e;
                        return List.of(E("assign", s, "targets", List.of(target(a.getVariable(), fn)),
                                "value", ex(a.getExpression(), fn, false), "aug", false));
                    }
                    if (e instanceof CompoundAssignmentTree) {
                        CompoundAssignmentTree a = (CompoundAssignmentTree) e;
                        Map<String, Object> l = ex(a.getVariable(), fn, false), r = ex(a.getExpression(), fn, false);
                        Map<String, Object> val = (a.getKind() == Tree.Kind.PLUS_ASSIGNMENT && (strish(l) || strish(r)))
                                ? E("str", a, "op", "concat", "parts", List.of(l, r))
                                : E("bin", a, "op", a.getKind().toString(), "l", l, "r", r);
                        return List.of(E("assign", s, "targets", List.of(target(a.getVariable(), fn)),
                                "value", val, "aug", true));
                    }
                    return List.of(E("expr", s, "value", ex(e, fn, false)));
                }
                case RETURN: {
                    ExpressionTree e = ((ReturnTree) s).getExpression();
                    return List.of(E("ret", s, "value", e == null ? null : ex(e, fn, false)));
                }
                case IF: {
                    IfTree t = (IfTree) s;
                    return List.of(E("if", s, "test", ex(t.getCondition(), fn, false),
                            "body", st(t.getThenStatement(), fn), "orelse", st(t.getElseStatement(), fn)));
                }
                case FOR_LOOP: {
                    ForLoopTree t = (ForLoopTree) s;
                    List<Object> out = new ArrayList<>();
                    for (StatementTree i : t.getInitializer()) out.addAll(st(i, fn));
                    List<Object> body = new ArrayList<>(st(t.getStatement(), fn));
                    for (ExpressionStatementTree u : t.getUpdate()) body.addAll(st(u, fn));
                    out.add(E("loop", s, "target", null, "iter",
                            t.getCondition() == null ? lit(true, "bool", s) : ex(t.getCondition(), fn, false), "body", body));
                    return out;
                }
                case ENHANCED_FOR_LOOP: {
                    EnhancedForLoopTree t = (EnhancedForLoopTree) s;
                    return List.of(E("loop", s, "target", E("name", t.getVariable(), "id", t.getVariable().getName().toString()),
                            "iter", ex(t.getExpression(), fn, false), "body", st(t.getStatement(), fn)));
                }
                case WHILE_LOOP: {
                    WhileLoopTree t = (WhileLoopTree) s;
                    return List.of(E("loop", s, "target", null, "iter", ex(t.getCondition(), fn, false),
                            "body", st(t.getStatement(), fn)));
                }
                case DO_WHILE_LOOP: {
                    DoWhileLoopTree t = (DoWhileLoopTree) s;
                    return List.of(E("loop", s, "target", null, "iter", ex(t.getCondition(), fn, false),
                            "body", st(t.getStatement(), fn)));
                }
                case TRY: {
                    TryTree t = (TryTree) s;
                    List<Object> handlers = new ArrayList<>();
                    for (CatchTree c : t.getCatches()) handlers.add(block(c.getBlock(), fn));
                    List<Object> body = block(t.getBlock(), fn);
                    Map<String, Object> tryStmt = E("try", s, "body", body, "handlers", handlers,
                            "final", t.getFinallyBlock() == null ? List.of() : block(t.getFinallyBlock(), fn));
                    if (t.getResources().isEmpty()) return List.of(tryStmt);
                    List<Object> items = new ArrayList<>();
                    for (Tree r : t.getResources()) {
                        if (r instanceof VariableTree) {
                            VariableTree v = (VariableTree) r;
                            items.add(m("ctx", ex(v.getInitializer(), fn, false), "target", E("name", v, "id", v.getName().toString())));
                        } else if (r instanceof ExpressionTree) {
                            items.add(m("ctx", ex((ExpressionTree) r, fn, false), "target", null));
                        }
                    }
                    return List.of(E("with", s, "items", items, "body", List.of(tryStmt)));
                }
                case SWITCH: {
                    SwitchTree t = (SwitchTree) s;
                    List<Object> body = new ArrayList<>();
                    for (CaseTree c : t.getCases()) body.addAll(caseBody(c, fn));
                    return List.of(E("if", s, "test", ex(t.getExpression(), fn, false), "body", body, "orelse", List.of()));
                }
                case THROW:
                    return List.of(E("expr", s, "value", ex(((ThrowTree) s).getExpression(), fn, false)), E("raise", s));
                case SYNCHRONIZED: return block(((SynchronizedTree) s).getBlock(), fn);
                case LABELED_STATEMENT: return st(((LabeledStatementTree) s).getStatement(), fn);
                case CLASS: klass((ClassTree) s, fn); return List.of();
                case ASSERT: return List.of(E("expr", s, "value", ex(((AssertTree) s).getCondition(), fn, false)));
                case YIELD: return List.of(E("expr", s, "value", ex(((YieldTree) s).getValue(), fn, false)));
                default: return List.of();
            }
        }

        List<Object> caseBody(CaseTree c, Integer fn) {
            List<Object> out = new ArrayList<>();
            if (c.getStatements() != null) {
                for (StatementTree x : c.getStatements()) out.addAll(st(x, fn));
            } else if (c.getBody() != null) {
                Tree b = c.getBody();
                if (b instanceof StatementTree) out.addAll(st((StatementTree) b, fn));
                else if (b instanceof ExpressionTree) out.add(E("expr", b, "value", ex((ExpressionTree) b, fn, false)));
            }
            return out;
        }

        Map<String, Object> target(ExpressionTree t, Integer fn) {
            if (t instanceof IdentifierTree) return E("name", t, "id", ((IdentifierTree) t).getName().toString());
            return ex(t, fn, false);
        }

        // ---------------- expressions
        Map<String, Object> ex(ExpressionTree t, Integer fn, boolean callback) {
            if (t == null) return lit(null, "none", cu);
            switch (t.getKind()) {
                case IDENTIFIER: return E("name", t, "id", ((IdentifierTree) t).getName().toString());
                case MEMBER_SELECT: {
                    MemberSelectTree s = (MemberSelectTree) t;
                    return E("attr", t, "obj", ex(s.getExpression(), fn, false), "attr", s.getIdentifier().toString());
                }
                case METHOD_INVOCATION: {
                    MethodInvocationTree c = (MethodInvocationTree) t;
                    List<Object> args = new ArrayList<>();
                    for (ExpressionTree a : c.getArguments()) args.add(ex(a, fn, true));
                    return E("call", t, "func", ex(c.getMethodSelect(), fn, false), "args", args, "kw", m(), "new", false);
                }
                case NEW_CLASS: {
                    NewClassTree n = (NewClassTree) t;
                    List<Object> args = new ArrayList<>();
                    for (ExpressionTree a : n.getArguments()) args.add(ex(a, fn, true));
                    ExpressionTree type = n.getIdentifier();
                    if (type instanceof ParameterizedTypeTree) type = (ExpressionTree) ((ParameterizedTypeTree) type).getType();
                    if (n.getClassBody() != null) klass(n.getClassBody(), fn);
                    return E("call", t, "func", ex(type, fn, false), "args", args, "kw", m(), "new", true);
                }
                case STRING_LITERAL: return lit(((LiteralTree) t).getValue(), "str", t);
                case CHAR_LITERAL: return lit(String.valueOf(((LiteralTree) t).getValue()), "num", t);
                case INT_LITERAL: case LONG_LITERAL: case FLOAT_LITERAL: case DOUBLE_LITERAL:
                    return lit(((LiteralTree) t).getValue(), "num", t);
                case BOOLEAN_LITERAL: return lit(((LiteralTree) t).getValue(), "bool", t);
                case NULL_LITERAL: return lit(null, "none", t);
                case PARENTHESIZED: return ex(((ParenthesizedTree) t).getExpression(), fn, callback);
                case TYPE_CAST: return ex(((TypeCastTree) t).getExpression(), fn, callback);
                case ARRAY_ACCESS: {
                    ArrayAccessTree a = (ArrayAccessTree) t;
                    return E("sub", t, "obj", ex(a.getExpression(), fn, false), "key", ex(a.getIndex(), fn, false));
                }
                case NEW_ARRAY: {
                    NewArrayTree a = (NewArrayTree) t;
                    List<Object> items = new ArrayList<>();
                    if (a.getInitializers() != null) for (ExpressionTree x : a.getInitializers()) items.add(ex(x, fn, false));
                    return E("coll", t, "t", "list", "items", items, "keys", List.of());
                }
                case CONDITIONAL_EXPRESSION: {
                    ConditionalExpressionTree c = (ConditionalExpressionTree) t;
                    return E("ifexp", t, "test", ex(c.getCondition(), fn, false), "body", ex(c.getTrueExpression(), fn, false),
                            "orelse", ex(c.getFalseExpression(), fn, false));
                }
                case LAMBDA_EXPRESSION: {
                    LambdaExpressionTree l = (LambdaExpressionTree) t;
                    Map<String, Object> rec = newFunction("<lambda>", null, fn, callback, line(t), endLine(t));
                    int idx = (Integer) rec.remove("_idx");
                    rec.put("params", params(l.getParameters()));
                    if (l.getBodyKind() == LambdaExpressionTree.BodyKind.EXPRESSION)
                        rec.put("body", List.of(E("ret", l.getBody(), "value", ex((ExpressionTree) l.getBody(), idx, false))));
                    else rec.put("body", block((BlockTree) l.getBody(), idx));
                    return E("func", t, "fn", idx);
                }
                case MEMBER_REFERENCE:
                    return E("other", t, "ch", List.of(ex(((MemberReferenceTree) t).getQualifierExpression(), fn, false)));
                case INSTANCE_OF:
                    return E("cmp", t, "ops", List.of("instanceof"), "l", ex(((InstanceOfTree) t).getExpression(), fn, false),
                            "rs", List.of(lit(null, "none", t)));
                case LOGICAL_COMPLEMENT:
                    return E("not", t, "v", ex(((UnaryTree) t).getExpression(), fn, false));
                case ASSIGNMENT: {
                    AssignmentTree a = (AssignmentTree) t;
                    return E("other", t, "ch", List.of(ex(a.getVariable(), fn, false), ex(a.getExpression(), fn, false)));
                }
                case SWITCH_EXPRESSION: {
                    SwitchExpressionTree sw = (SwitchExpressionTree) t;
                    List<Object> ch = new ArrayList<>();
                    ch.add(ex(sw.getExpression(), fn, false));
                    for (CaseTree c : sw.getCases()) {
                        if (c.getBody() instanceof ExpressionTree) ch.add(ex((ExpressionTree) c.getBody(), fn, false));
                    }
                    return E("other", t, "ch", ch);
                }
                case PARAMETERIZED_TYPE:
                    return ex((ExpressionTree) ((ParameterizedTypeTree) t).getType(), fn, callback);
                case PRIMITIVE_TYPE: case ARRAY_TYPE:
                    return E("name", t, "id", t.toString());
                default:
                    if (t instanceof BinaryTree) {
                        BinaryTree b = (BinaryTree) t;
                        Map<String, Object> l = ex(b.getLeftOperand(), fn, false), r = ex(b.getRightOperand(), fn, false);
                        switch (t.getKind()) {
                            case PLUS:
                                if (strish(l) || strish(r)) {
                                    List<Object> parts = new ArrayList<>();
                                    for (Map<String, Object> side : List.of(l, r)) {
                                        if ("str".equals(side.get("k")) && "concat".equals(side.get("op")))
                                            parts.addAll((List<?>) side.get("parts"));
                                        else parts.add(side);
                                    }
                                    return E("str", t, "op", "concat", "parts", parts);
                                }
                                return E("bin", t, "op", "+", "l", l, "r", r);
                            case EQUAL_TO: return E("cmp", t, "ops", List.of("eq"), "l", l, "rs", List.of(r));
                            case NOT_EQUAL_TO: return E("cmp", t, "ops", List.of("ne"), "l", l, "rs", List.of(r));
                            case LESS_THAN: return E("cmp", t, "ops", List.of("lt"), "l", l, "rs", List.of(r));
                            case LESS_THAN_EQUAL: return E("cmp", t, "ops", List.of("le"), "l", l, "rs", List.of(r));
                            case GREATER_THAN: return E("cmp", t, "ops", List.of("gt"), "l", l, "rs", List.of(r));
                            case GREATER_THAN_EQUAL: return E("cmp", t, "ops", List.of("ge"), "l", l, "rs", List.of(r));
                            case CONDITIONAL_AND: return E("boolop", t, "op", "and", "vals", List.of(l, r));
                            case CONDITIONAL_OR: return E("boolop", t, "op", "or", "vals", List.of(l, r));
                            default: return E("bin", t, "op", t.getKind().toString(), "l", l, "r", r);
                        }
                    }
                    if (t instanceof UnaryTree) return E("other", t, "ch", List.of(ex(((UnaryTree) t).getExpression(), fn, false)));
                    if (t instanceof CompoundAssignmentTree) {
                        CompoundAssignmentTree a = (CompoundAssignmentTree) t;
                        return E("other", t, "ch", List.of(ex(a.getVariable(), fn, false), ex(a.getExpression(), fn, false)));
                    }
                    return E("other", t, "ch", List.of());
            }
        }

        Map<String, Object> result(String rel, List<String> lines) {
            return m("path", rel, "lang", "java", "module", module, "imports", imports, "functions", functions,
                    "classes", classes, "body", body, "routes", List.of(), "lines", lines);
        }
    }

    static String moduleId(CompilationUnitTree cu, String rel) {
        String stem = Paths.get(rel).getFileName().toString().replaceAll("\\.java$", "");
        ExpressionTree pkg = cu.getPackageName();
        return pkg == null ? stem : pkg.toString() + "." + stem;
    }

    public static void main(String[] args) throws Exception {
        JavaCompiler javac = ToolProvider.getSystemJavaCompiler();
        if (javac == null) {
            System.err.println("cxsast: this Java runtime has no compiler (jdk.compiler). Install a JDK 11+, not just a JRE.");
            System.exit(3);
        }
        if (args.length > 0 && args[0].equals("--version")) {
            System.out.write(("{\"java\":\"" + System.getProperty("java.version") + "\"}").getBytes(StandardCharsets.UTF_8));
            System.out.flush();
            return;
        }
        Path root = Paths.get(args[0]);
        List<String> rels = new ArrayList<>();
        try (BufferedReader r = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8))) {
            String l;
            while ((l = r.readLine()) != null) if (!l.isBlank()) rels.add(l.trim());
        }
        Map<URI, String> byUri = new HashMap<>();
        Map<String, String> texts = new HashMap<>();
        List<JavaFileObject> sources = new ArrayList<>();
        List<Object> out = new ArrayList<>();
        for (String rel : rels) {
            Path p = root.resolve(rel);
            String text;
            try {
                byte[] bytes = Files.readAllBytes(p);
                text = new String(bytes, StandardCharsets.UTF_8);
            } catch (IOException e) {
                out.add(m("path", rel, "error", e.toString()));
                continue;
            }
            final String src = text;
            URI uri = URI.create("string:///" + rel.replace('\\', '/').replace(" ", "%20"));
            sources.add(new SimpleJavaFileObject(uri, JavaFileObject.Kind.SOURCE) {
                @Override public CharSequence getCharContent(boolean ignore) { return src; }
            });
            byUri.put(uri, rel);
            texts.put(rel, text);
        }
        if (!sources.isEmpty()) {
            DiagnosticCollector<JavaFileObject> diags = new DiagnosticCollector<>();
            StandardJavaFileManager fm = javac.getStandardFileManager(diags, null, StandardCharsets.UTF_8);
            JavacTask task = (JavacTask) javac.getTask(null, fm, diags, List.of("-proc:none", "-Xlint:none"), null, sources);
            SourcePositions sp = Trees.instance(task).getSourcePositions();
            for (CompilationUnitTree cu : task.parse()) {
                String rel = byUri.get(cu.getSourceFile().toUri());
                try {
                    Lower lo = new Lower(cu, sp, moduleId(cu, rel));
                    lo.unit();
                    out.add(lo.result(rel, Arrays.asList(texts.get(rel).split("\r?\n", -1))));
                } catch (Throwable e) {
                    out.add(m("path", rel, "error", e.toString()));
                }
            }
        }
        StringBuilder sb = new StringBuilder();
        json(sb, out);
        System.out.write(sb.toString().getBytes(StandardCharsets.UTF_8));
        System.out.flush();
    }
}
