package ghidraai;

import java.util.concurrent.atomic.AtomicInteger;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JEditorPane;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JTable;
import javax.swing.JTextField;
import org.junit.After;
import org.junit.Test;
import static org.junit.Assert.*;
import static ghidraai.TestFixtures.*;

public class GhidraAIPanelTest {
    private GhidraAIPanel panel;
    @After public void dispose() throws Exception { onEdt(() -> { if (panel != null) panel.dispose(); }); }

    @Test public void excludesExternalDeletedFunctionsAndFiltersCaseInsensitively() throws Exception {
        onEdt(() -> {
            var program = new ProgramFixture();
            var root = program.function("Root_Function", 0x1000);
            program.function("helper", 0x2000);
            program.function("external", 0x3000).external = true;
            program.function("deleted", 0x4000).deleted = true;
            panel = new GhidraAIPanel(() -> {}, () -> {});
            assertFalse(named(panel, "analyzeFunctionButton", JButton.class).isEnabled());
            panel.setProgram(program.program);
            assertEquals(2, named(panel, "rootFunctionList", JList.class).getModel().getSize());
            var filter = named(panel, "functionFilter", JTextField.class); filter.setText("ROOT");
            assertEquals(1, named(panel, "rootFunctionList", JList.class).getModel().getSize());
            panel.selectFunction(root.function); filter.setText("helper");
            assertNull(panel.getSelectedFunction());
            panel.selectFunction(root.function);
            assertEquals("", filter.getText());
            assertSame(root.function, panel.getSelectedFunction());
        });
    }

    @Test public void callbacksAndRunningStatePreventDuplicateAnalyzeClicks() throws Exception {
        onEdt(() -> {
            var analyze = new AtomicInteger(); var follow = new AtomicInteger();
            panel = new GhidraAIPanel(analyze::incrementAndGet, follow::incrementAndGet);
            var program = new ProgramFixture(); var root = program.function("root", 0x1000);
            panel.setProgram(program.program); panel.selectFunction(root.function);
            var button = named(panel, "analyzeFunctionButton", JButton.class);
            button.doClick(); assertEquals(1, analyze.get());
            panel.setAnalysisRunning(true); button.doClick(); assertEquals(1, analyze.get());
            assertTrue(named(panel, "analysisStatus", JLabel.class).getText().contains("Analyzing root"));
            panel.setAnalysisRunning(false); assertTrue(button.isEnabled());
            var followBox = named(panel, "followCodeBrowser", JCheckBox.class);
            followBox.doClick(); assertTrue(panel.isFollowingLocation()); assertEquals(1, follow.get());
            followBox.doClick(); assertFalse(panel.isFollowingLocation()); assertEquals(1, follow.get());
        });
    }

    @Test public void rootAndProgramChangesClearSupportsButRefreshPreservesThem() throws Exception {
        onEdt(() -> {
            var program = new ProgramFixture(); var root = program.function("root", 0x1000);
            var helper = program.function("helper", 0x2000); root.called.add(helper.function);
            panel = new GhidraAIPanel(() -> {}, () -> {});
            panel.setProgram(program.program); panel.selectFunction(root.function);
            named(panel, "supportingFunctionsTable", JTable.class).setValueAt(true, 0, 0);
            panel.refreshFunctions(); assertEquals(1, panel.getSupportingScriptArguments().length);
            panel.selectFunction(helper.function); assertEquals(0, panel.getSupportingScriptArguments().length);
            panel.setProgram(null); assertNull(panel.getSelectedFunction());
            assertFalse(named(panel, "analyzeFunctionButton", JButton.class).isEnabled());
            assertTrue(program.listeners.isEmpty());
        });
    }

    @Test public void errorsAndSuccessArePresentedAndResultPaneIsReadOnly() throws Exception {
        onEdt(() -> {
            panel = new GhidraAIPanel(() -> {}, () -> {});
            panel.showError("<script>bad</script>");
            assertEquals("Analysis failed.", named(panel, "analysisStatus", JLabel.class).getText());
            JEditorPane output = named(panel, "analysisResults", JEditorPane.class);
            assertFalse(output.isEditable()); assertFalse(output.getText().contains("<script>"));
            panel.showOutput(report("read();"));
            assertEquals("Analysis complete.", named(panel, "analysisStatus", JLabel.class).getText());
            assertTrue(output.getText().contains("Vulnerability Classification"));
            panel.showOutput("Analysis cancelled.");
            assertEquals("Analysis cancelled.", named(panel, "analysisStatus", JLabel.class).getText());
        });
    }
}
