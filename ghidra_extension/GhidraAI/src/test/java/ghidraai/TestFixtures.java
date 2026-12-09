package ghidraai;

import java.awt.Component;
import java.awt.Container;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import javax.swing.SwingUtilities;
import ghidra.framework.model.DomainObjectListener;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.address.GenericAddressSpace;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Program;
import static org.junit.Assert.*;

/** Small interface fakes; production Swing components and formatters remain real. */
final class TestFixtures {
    private static final AddressSpace SPACE = new GenericAddressSpace("ram", 32, AddressSpace.TYPE_RAM, 0);

    static final class ProgramFixture {
        final List<Function> functions = new ArrayList<>();
        final List<DomainObjectListener> listeners = new ArrayList<>();
        final FunctionManager manager = proxy(FunctionManager.class, (object, method, args) -> {
            if (!method.getName().equals("getFunctions")) throw new UnsupportedOperationException(method.getName());
            Iterator<Function> iterator = List.copyOf(functions).iterator();
            return proxy(FunctionIterator.class, (it, call, values) -> switch (call.getName()) {
                case "hasNext" -> iterator.hasNext();
                case "next" -> iterator.next();
                case "iterator" -> it;
                default -> throw new UnsupportedOperationException(call.getName());
            });
        });
        final Program program = proxy(Program.class, (object, method, args) -> switch (method.getName()) {
            case "getFunctionManager" -> manager;
            case "addListener" -> { listeners.add((DomainObjectListener) args[0]); yield null; }
            case "removeListener" -> { listeners.remove(args[0]); yield null; }
            default -> throw new UnsupportedOperationException(method.getName());
        });

        FunctionFixture function(String name, long entry) {
            FunctionFixture fixture = new FunctionFixture(name, entry);
            fixture.program = program;
            functions.add(fixture.function);
            return fixture;
        }
    }

    static final class FunctionFixture {
        String name;
        Address entry;
        boolean external;
        boolean deleted;
        boolean thunk;
        Function target;
        Program program;
        final Set<Function> called = new LinkedHashSet<>();
        final Function function = proxy(Function.class, (object, method, args) -> switch (method.getName()) {
            case "getName" -> name;
            case "getEntryPoint" -> entry;
            case "isExternal" -> external;
            case "isDeleted" -> deleted;
            case "isThunk" -> thunk;
            case "getThunkedFunction" -> target;
            case "getCalledFunctions" -> new LinkedHashSet<>(called);
            case "getProgram" -> program;
            default -> throw new UnsupportedOperationException(method.getName());
        });

        FunctionFixture(String name, long entry) { this.name = name; this.entry = SPACE.getAddress(entry); }
    }

    static <T> T proxy(Class<T> type, java.lang.reflect.InvocationHandler handler) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type},
            (object, method, args) -> switch (method.getName()) {
                case "equals" -> object == args[0];
                case "hashCode" -> System.identityHashCode(object);
                case "toString" -> type.getSimpleName() + "Fixture";
                default -> handler.invoke(object, method, args);
            }));
    }

    static <T extends Component> T named(Container root, String name, Class<T> type) {
        Component found = find(root, name);
        assertNotNull("Missing component " + name, found);
        return type.cast(found);
    }

    private static Component find(Container root, String name) {
        for (Component child : root.getComponents()) {
            if (name.equals(child.getName())) return child;
            if (child instanceof Container container) {
                Component found = find(container, name);
                if (found != null) return found;
            }
        }
        return null;
    }

    static void onEdt(Runnable action) throws Exception { SwingUtilities.invokeAndWait(action); }

    static String report(String code) {
        return String.join("\n", "Program: sample.exe", "Function:", "root", "Address:", "00401000",
            "===== ANALYSIS RESULT =====", "Vulnerability Classification:", "Potential vulnerability: unsafe access",
            "Vulnerable Code Isolation:", code, "Root Cause & Impact Analysis:", "Review the supplied access.",
            "Remediation & Patch Verification:", "Add a precondition and test boundaries.");
    }
}
