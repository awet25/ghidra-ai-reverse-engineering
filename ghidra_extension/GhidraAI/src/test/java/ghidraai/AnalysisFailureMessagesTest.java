package ghidraai;

import java.util.Arrays;
import java.util.Collection;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import static org.junit.Assert.*;

@RunWith(Parameterized.class)
public class AnalysisFailureMessagesTest {
    @Parameterized.Parameters(name="{index}: {0}") public static Collection<Object[]> cases() {
        return Arrays.asList(new Object[][] {
            {"Read timed out", "timed out"},
            {"HTTPConnectionPool: connection refused", "Could not reach the analysis service"},
            {"No PyGhidra provider is available", "Start Ghidra with PyGhidra"},
            {"AI structured report is not complete valid JSON.", "did not match the four-section report"},
            {"AI report contains unsupported CVE identifiers", "failed source checks"},
            {"AI report contains unsupported CVSS scoring", "failed source checks"},
            {"AI report contains unsupported code", "failed source checks"},
            {"AI report quotes code without an established finding", "failed source checks"},
            {"Ollama response reached its output limit", "reached its output limit"},
            {"Unknown backend failure", "See the Ghidra console"}
        });
    }
    private final String detail;
    private final String expected;
    public AnalysisFailureMessagesTest(String detail, String expected) { this.detail = detail; this.expected = expected; }

    @Test public void errorsHaveReadableMessagesAndFailureStatus() {
        for (String prefix : new String[] {"AI analysis failed: ", "AI analysis failed:\n", "Could not start analysis: "}) {
            var result = AnalysisOutputFormatter.present(prefix + detail);
            assertEquals("Analysis failed.", result.status());
            assertTrue(result.html(), result.html().contains(expected));
        }
    }
}
