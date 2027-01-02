import com.sun.source.tree.*;
import com.sun.source.util.*;
import javax.tools.ToolProvider;
import java.nio.file.*;
import java.util.*;

class StandardsAudit {
    public static void main(String[] args) throws Exception {
        var compiler = ToolProvider.getSystemJavaCompiler();
        try (var manager = compiler.getStandardFileManager(null, null, null)) {
            var files = new ArrayList<Path>();
            for (String root : List.of("src/main/java", "src/test/java"))
                try (var paths = Files.walk(Path.of(root))) {
                    paths.filter(p -> p.toString().endsWith(".java")).forEach(files::add);
                }
            var task = (JavacTask) compiler.getTask(null, manager, null, List.of("-proc:none"), null,
                    manager.getJavaFileObjectsFromPaths(files));
            var trees = Trees.instance(task);
            int[] counts = new int[3];
            for (var unit : task.parse()) {
                var lines = Files.readAllLines(Path.of(unit.getSourceFile().toUri()));
                String source = unit.getSourceFile().getCharContent(true).toString();
                new TreeScanner<Void, Void>() {
                    @Override public Void visitClass(ClassTree type, Void unused) {
                        if (type.getSimpleName().contentEquals("State")) return null;
                        if (unit.getSourceFile().getName().endsWith("Steps.java")
                                || unit.getSourceFile().getName().endsWith("BddHooks.java")) {
                            for (Tree member : type.getMembers()) {
                                if (!(member instanceof VariableTree field)) continue;
                                var flags = field.getModifiers().getFlags();
                                boolean constant = flags.contains(javax.lang.model.element.Modifier.STATIC)
                                        && flags.contains(javax.lang.model.element.Modifier.FINAL);
                                boolean dependency = flags.contains(javax.lang.model.element.Modifier.PRIVATE)
                                        && flags.contains(javax.lang.model.element.Modifier.FINAL);
                                if (!constant && !dependency) {
                                    counts[2]++;
                                    System.out.println("FIELD " + unit.getSourceFile().getName() + " " + field.getName());
                                }
                            }
                        }
                        return super.visitClass(type, unused);
                    }
                    @Override public Void visitMethod(MethodTree method, Void unused) {
                        boolean dto = unit.getSourceFile().getName().replace('\\', '/').contains("/dto/") || (method.getName().contentEquals("<init>") && unit.getSourceFile().getName().endsWith("IdentityProperties.java"));
                        if (method.getParameters().size() > 7 && !dto) {
                            counts[0]++;
                            System.out.println("ARGS " + unit.getSourceFile().getName() + " " + method.getName());
                        }
                        if (method.getBody() != null) {
                            var pos = trees.getSourcePositions();
                            long start = pos.getStartPosition(unit, method.getBody());
                            long end = pos.getEndPosition(unit, method.getBody());
                            int first = (int) unit.getLineMap().getLineNumber(start) - 1;
                            String body = source.substring((int) start + 1, (int) end - 1);
                            int count = 0;
                            boolean comment = false;
                            for (String raw : body.split("\\R")) {
                                String line = raw.trim();
                                if (line.startsWith("/*")) comment = true;
                                if (comment) { if (line.contains("*/")) comment = false; continue; }
                                if (!line.isEmpty() && !line.startsWith("//") && !line.startsWith("@")
                                        && !line.matches("[{};\\s]+")) count++;
                            }
                            if (count > 15) {
                                counts[1]++;
                                System.out.println("LENGTH " + unit.getSourceFile().getName() + ":" + (first + 1)
                                        + " " + method.getName() + " " + count);
                            }
                        }
                        return super.visitMethod(method, unused);
                    }
                }.scan(unit, null);
            }
            System.out.println("Arguments > 7: " + counts[0]);
            System.out.println("Body lines > 15: " + counts[1]);
            System.out.println("Mutable or non-private step fields: " + counts[2]);
        }
    }
}
