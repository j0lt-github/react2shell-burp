package burp;

import burp.model.ScanResult;

import java.net.URL;
import java.util.Locale;

/**
 * Scanner issue representation for React2Shell findings.
 */
public class React2ShellIssue implements IScanIssue {
    private final IHttpRequestResponse[] messages;
    private final IExtensionHelpers helpers;
    private final ScanResult result;
    private final URL url;

    public React2ShellIssue(IHttpRequestResponse message, IExtensionHelpers helpers, ScanResult result) {
        this.messages = new IHttpRequestResponse[]{message};
        this.helpers = helpers;
        this.result = result;
        this.url = helpers.analyzeRequest(message).getUrl();
    }

    @Override
    public IHttpRequestResponse[] getHttpMessages() {
        return messages;
    }

    @Override
    public IHttpService getHttpService() {
        return messages[0].getHttpService();
    }

    @Override
    public String getConfidence() {
        return result.isVulnerable() ? "Certain" : "Firm";
    }

    @Override
    public String getIssueBackground() {
        return "CVE-2025-55182 (React2Shell) is a pre-authentication remote code execution flaw in React Server Components (react-server-dom-*). " +
                "Server Action endpoints deserialize attacker-controlled payloads, allowing arbitrary code execution. " +
                "Affected: react-server-dom-webpack/turbopack/parcel versions 19.0.0, 19.1.0, 19.1.1, 19.2.0 and frameworks that bundle them.";
    }

    /**
     * Issue 7b: Burp renders issue detail strings as HTML. Any server-controlled
     * value included verbatim could inject arbitrary HTML — including remote
     * image tags that act as beacons when an analyst views the finding.
     * All response-derived fields are HTML-encoded before inclusion.
     */
    @Override
    public String getIssueDetail() {
        StringBuilder sb = new StringBuilder();
        sb.append("Path tested: ").append(htmlEncode(result.getPathTested()));
        sb.append("<br>Status code: ").append(result.getStatusCode());
        sb.append("<br>Evidence: ")
          .append(result.getEvidence() == null ? "None captured" : htmlEncode(result.getEvidence()));
        if (result.getCommandUsed() != null && !result.getCommandUsed().trim().isEmpty()) {
            sb.append("<br>Command (PoC): ").append(htmlEncode(result.getCommandUsed()));
        }
        if (result.isCollaboratorHit()) {
            sb.append("<br>Collaborator: ").append(htmlEncode(result.getCollaboratorEvidence()));
        }
        sb.append("<br>Mode: ").append(htmlEncode(result.getMessage()));
        return sb.toString();
    }

    @Override
    public String getIssueName() {
        return "React2Shell / CVE-2025-55182";
    }

    @Override
    public int getIssueType() {
        return 0x08000000; // extension defined
    }

    @Override
    public String getRemediationBackground() {
        return "Upgrade to patched React Server Components releases (19.0.1 / 19.1.2 / 19.2.1) or framework versions carrying the fix. " +
                "If upgrading immediately is not possible, temporarily disable Server Actions or block POST requests with Next-Action/RSC headers.";
    }

    @Override
    public String getRemediationDetail() {
        return null;
    }

    @Override
    public String getSeverity() {
        return result.isVulnerable() ? "High" : "Information";
    }

    @Override
    public URL getUrl() {
        return url;
    }

    // -----------------------------------------------------------------------
    // Utility
    // -----------------------------------------------------------------------

    /**
     * Maps a Burp issue severity string to an ordered rank so higher-severity
     * findings take precedence over informational ones during consolidation.
     */
    public static int severityRank(String severity) {
        if (severity == null) {
            return 0;
        }
        switch (severity.toLowerCase(Locale.ROOT)) {
            case "high":
                return 3;
            case "medium":
                return 2;
            case "low":
                return 1;
            default:
                return 0;
        }
    }

    /**
     * Compares two issue URLs by scheme, host, effective port, and file
     * without triggering {@link URL#equals(Object)} DNS resolution.
     */
    public static boolean sameUrl(URL a, URL b) {
        if (a == b) {
            return true;
        }
        if (a == null || b == null) {
            return false;
        }
        String protoA = a.getProtocol() == null ? "" : a.getProtocol().toLowerCase(Locale.ROOT);
        String protoB = b.getProtocol() == null ? "" : b.getProtocol().toLowerCase(Locale.ROOT);
        if (!protoA.equals(protoB)) {
            return false;
        }
        String hostA = a.getHost() == null ? "" : a.getHost().toLowerCase(Locale.ROOT);
        String hostB = b.getHost() == null ? "" : b.getHost().toLowerCase(Locale.ROOT);
        if (!hostA.equals(hostB)) {
            return false;
        }
        if (effectivePort(a) != effectivePort(b)) {
            return false;
        }
        String fileA = (a.getFile() == null || a.getFile().isEmpty()) ? "/" : a.getFile();
        String fileB = (b.getFile() == null || b.getFile().isEmpty()) ? "/" : b.getFile();
        return fileA.equals(fileB);
    }

    private static int effectivePort(URL url) {
        int port = url.getPort();
        if (port != -1) {
            return port;
        }
        return "https".equalsIgnoreCase(url.getProtocol()) ? 443 : 80;
    }

    /**
     * Returns {@code true} if the issue represents a Collaborator-confirmed finding.
     */
    public static boolean isCollaboratorIssue(IScanIssue issue) {
        if (issue == null) {
            return false;
        }
        if (issue instanceof React2ShellIssue) {
            return ((React2ShellIssue) issue).result.isCollaboratorHit();
        }
        String detail = issue.getIssueDetail();
        return detail != null
                && (detail.contains("Collaborator:") || detail.contains("Collaborator callback"));
    }

    /**
     * HTML-encodes a string so that server-controlled values cannot inject
     * markup into Burp's issue detail panel.
     *
     * @param input the raw string (may be null)
     * @return the HTML-safe string, or an empty string if input is null
     */
    private static String htmlEncode(String input) {
        if (input == null) {
            return "";
        }
        return input
                .replace("&",  "&amp;")
                .replace("<",  "&lt;")
                .replace(">",  "&gt;")
                .replace("\"", "&quot;")
                .replace("'",  "&#39;");
    }
}
