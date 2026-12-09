package ghidraai;

import javax.swing.JCheckBox;
import javax.swing.JLabel;
import javax.swing.JTable;
import org.junit.Test;
import static org.junit.Assert.*;
import static ghidraai.TestFixtures.*;

public class SupportingFunctionsPanelTest {
    @Test public void listsOnlyResolvedInternalDirectCalleesAndKeepsThunkEntry() throws Exception {
        onEdt(() -> {
            var root = new FunctionFixture("root", 0x1000);
            var helper = new FunctionFixture("helper", 0x2000);
            var thunk = new FunctionFixture("alias", 0x1800); thunk.thunk = true; thunk.target = helper.function;
            var external = new FunctionFixture("external", 0x3000); external.external = true;
            var deleted = new FunctionFixture("deleted", 0x4000); deleted.deleted = true;
            var unresolved = new FunctionFixture("unresolved", 0x5000); unresolved.thunk = true;
            var toRoot = new FunctionFixture("recursive_alias", 0x6000); toRoot.thunk = true; toRoot.target = root.function;
            root.called.addAll(java.util.List.of(helper.function, external.function, thunk.function,
                deleted.function, unresolved.function, toRoot.function, root.function));
            var panel = new SupportingFunctionsPanel(); panel.setRootFunction(root.function);
            JTable table = named(panel, "supportingFunctionsTable", JTable.class);
            assertEquals(2, table.getRowCount());
            assertEquals("alias", table.getValueAt(0, 1));
            assertEquals("00001800", table.getValueAt(0, 2));
            assertEquals(0, panel.getScriptArguments().length);
        });
    }

    @Test public void selectionCapCanBeRecoveredByUncheckingAndArgumentsAreSorted() throws Exception {
        onEdt(() -> {
            var root = new FunctionFixture("root", 0x1000);
            for (int i = 0; i < 6; i++) root.called.add(new FunctionFixture("helper" + i, 0x2000 + i).function);
            var panel = new SupportingFunctionsPanel(); panel.setRootFunction(root.function);
            JTable table = named(panel, "supportingFunctionsTable", JTable.class);
            for (int i = 4; i >= 0; i--) table.setValueAt(true, i, 0);
            table.setValueAt(true, 5, 0);
            assertEquals(Boolean.FALSE, table.getValueAt(5, 0));
            assertEquals(5, panel.getScriptArguments().length);
            assertTrue(named(panel, "supportingFunctionNotice", JLabel.class).getText().contains("Maximum 5"));
            table.setValueAt(false, 0, 0); table.setValueAt(true, 5, 0);
            assertArrayEquals(new String[] {"support=00002001", "support=00002002", "support=00002003",
                "support=00002004", "support=00002005"}, panel.getScriptArguments());
            assertEquals("Supporting Functions (5 / 5 selected)", named(panel, "supportingFunctionCount", JLabel.class).getText());
        });
    }

    @Test public void sameRootPreservesSelectionsAndChangingRootClearsThem() throws Exception {
        onEdt(() -> {
            var root = new FunctionFixture("root", 0x1000);
            root.called.add(new FunctionFixture("helper", 0x2000).function);
            var panel = new SupportingFunctionsPanel(); panel.setRootFunction(root.function);
            JTable table = named(panel, "supportingFunctionsTable", JTable.class);
            table.setValueAt(true, 0, 0); panel.setRootFunction(root.function);
            assertEquals(1, panel.getScriptArguments().length);
            panel.setRootFunction(new FunctionFixture("other", 0x3000).function);
            assertEquals(0, panel.getScriptArguments().length);
            assertEquals(0, table.getRowCount());
            panel.clear();
            assertEquals("Select a root function to view direct internal callees.",
                named(panel, "supportingFunctionsEmpty", JLabel.class).getText());
        });
    }

    @Test public void pendingCheckboxEditIsCommittedBeforeSnapshot() throws Exception {
        onEdt(() -> {
            var root = new FunctionFixture("root", 0x1000);
            root.called.add(new FunctionFixture("helper", 0x2000).function);
            var panel = new SupportingFunctionsPanel(); panel.setRootFunction(root.function);
            JTable table = named(panel, "supportingFunctionsTable", JTable.class);
            assertTrue(table.editCellAt(0, 0));
            ((JCheckBox) table.getEditorComponent()).setSelected(true);
            assertArrayEquals(new String[] {"support=00002000"}, panel.getScriptArguments());
            assertFalse(table.isEditing());
        });
    }
}
