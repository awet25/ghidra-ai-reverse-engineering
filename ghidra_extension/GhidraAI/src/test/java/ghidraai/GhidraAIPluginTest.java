package ghidraai;

import java.io.File;
import java.nio.file.Files;
import generic.jar.ResourceFile;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import static org.junit.Assert.*;

public class GhidraAIPluginTest {
    @Rule public TemporaryFolder temporary = new TemporaryFolder();

    @Test public void missingModuleOrMissingBundledScriptDoesNotUseOtherCopies() throws Exception {
        assertNull(GhidraAIPlugin.findAnalysisScript(null));
        File module = temporary.newFolder("module");
        Files.writeString(temporary.getRoot().toPath().resolve("AnalyzeCurrentFunction.py"), "# unrelated copy");
        assertNull(GhidraAIPlugin.findAnalysisScript(new ResourceFile(module)));
        new File(module, "ghidra_scripts/AnalyzeCurrentFunction.py").mkdirs();
        assertNull(GhidraAIPlugin.findAnalysisScript(new ResourceFile(module)));
    }

    @Test public void resolvesOnlyTheEntryPointInsideTheSpecifiedExtension() throws Exception {
        File module = temporary.newFolder("installedExtension");
        File scripts = new File(module, "ghidra_scripts"); assertTrue(scripts.mkdir());
        File bundled = new File(scripts, "AnalyzeCurrentFunction.py");
        Files.writeString(bundled.toPath(), "# bundled entry point");
        var result = GhidraAIPlugin.findAnalysisScript(new ResourceFile(module));
        assertNotNull(result);
        assertEquals(bundled.getCanonicalPath(), result.getFile(false).getCanonicalPath());
    }
}
