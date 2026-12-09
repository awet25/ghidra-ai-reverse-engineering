package ghidraai;

import org.junit.Test;
import static org.junit.Assert.*;
import static ghidraai.TestFixtures.*;

public class AnalysisOutputFormatterTest {
    @Test public void completeReportKeepsIdentityAndEscapesUntrustedHtml() {
        var result = AnalysisOutputFormatter.present(report("if (a < b) {\n  out[i] = value & mask;\n}"));
        assertEquals("Analysis complete.", result.status());
        assertTrue(result.html().contains("<h3>Function</h3><p>root</p>"));
        assertTrue(result.html().contains("<h3>Address</h3><p>00401000</p>"));
        assertTrue(result.html().contains("<pre>if (a &lt; b) {\n  out[i] = value &amp; mask;\n}</pre>"));
        String html = AnalysisOutputFormatter.format(report("<script>alert(1)</script>"));
        assertFalse(html.contains("<script>"));
        assertTrue(html.contains("&lt;script&gt;"));
    }

    @Test public void debugAndTransportMessagesDoNotBecomeReportText() {
        String input = report("read();").replace("Review the supplied access.",
            "Review the supplied access.\nDEBUG: internal diagnostics\nSending function to Qwen...");
        String html = AnalysisOutputFormatter.format(input);
        assertFalse(html.contains("internal diagnostics"));
        assertFalse(html.contains("Sending function"));
        assertTrue(html.contains("Review the supplied access."));
    }

    @Test public void absentOutputOrMissingSentinelCannotLookSuccessful() {
        for (String input : new String[] {null, "", "  ", "Function:\nroot\nAddress:\n1000"}) {
            assertEquals("Analysis failed.", AnalysisOutputFormatter.present(input).status());
        }
    }

    @Test public void missingRequiredSectionRejectsOtherwiseCompleteOutput() {
        String input = report("read();").replace("Remediation & Patch Verification:", "Unknown heading:");
        assertEquals("Analysis failed.", AnalysisOutputFormatter.present(input).status());
    }

    @Test public void cancellationAndTracebacksAreNotSuccessfulReports() {
        assertEquals("Analysis cancelled.", AnalysisOutputFormatter.present("Analysis cancelled.").status());
        for (String failure : new String[] {"Traceback (most recent call last):", "at ghidraai.Worker.run(Worker.java:42)"}) {
            assertEquals("Analysis failed.", AnalysisOutputFormatter.present(report("read();") + "\n" + failure).status());
        }
    }

    @Test public void messageAndErrorViewsEscapeHtmlAndKeepLineBreaks() {
        String html = AnalysisOutputFormatter.error("<img src=x>\nTry & retry").html();
        assertTrue(html.contains("&lt;img src=x&gt;<br>Try &amp; retry"));
        assertFalse(html.contains("<img"));
        assertTrue(AnalysisOutputFormatter.message("a\nb").contains("a<br>b"));
    }
}
