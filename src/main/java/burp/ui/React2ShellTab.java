package burp.ui;

import burp.IBurpExtenderCallbacks;
import burp.IExtensionHelpers;
import burp.IHttpRequestResponse;
import burp.IHttpService;
import burp.IRequestInfo;
import burp.model.ScanOptions;
import burp.model.ScanResult;
import burp.scanner.React2ShellScanner;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import java.awt.*;
import java.net.URI;
import java.net.URL;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Pattern;

/**
 * UI tab that orchestrates manual scans and renders status.
 */
public class React2ShellTab extends JPanel {

    private static final Pattern VALID_HOST_PATTERN = Pattern.compile(
            "^(\\[[0-9A-Fa-f:]+(%[A-Za-z0-9._~-]+)?\\]"
            + "|[A-Za-z0-9](?:[A-Za-z0-9_-]*[A-Za-z0-9])?(?:\\.[A-Za-z0-9](?:[A-Za-z0-9_-]*[A-Za-z0-9])?)*\\.?)$"
    );

    private final IBurpExtenderCallbacks callbacks;
    private final IExtensionHelpers helpers;
    private final React2ShellScanner scanner;
    private final ExecutorService executor = Executors.newFixedThreadPool(4, r -> {
        Thread t = new Thread(r, "react2shell-manual-scanner");
        t.setDaemon(true);
        return t;
    });
    private final AtomicInteger activeManualScans = new AtomicInteger(0);

    private final JTextField targetField = new JTextField();
    private final JTextField pathField = new JTextField("/");
    private final JRadioButton safeCheckButton = new JRadioButton("Safe digest check");
    private final JRadioButton pocButton = new JRadioButton("PoC redirect check");
    private final JCheckBox windowsPayload = new JCheckBox("Windows payload");
    private final JCheckBox followRedirects = new JCheckBox("Follow same-host/port redirects", true);
    private final JTextField commandField = new JTextField(ScanOptions.DEFAULT_UNIX_COMMAND);
    private final JCheckBox collaboratorOob = new JCheckBox("Use Burp Collaborator (PoC)");
    private final JSpinner collaboratorWait = new JSpinner(new SpinnerNumberModel(60, 30, 120, 5));
    private final JTextArea headersArea = new JTextArea(4, 20);
    private final JTextArea logArea = new JTextArea();
    private final JLabel statusLabel = new JLabel("Ready");

    public React2ShellTab(IBurpExtenderCallbacks callbacks, IExtensionHelpers helpers, React2ShellScanner scanner) {
        this.callbacks = callbacks;
        this.helpers = helpers;
        this.scanner = scanner;

        setLayout(new BorderLayout(0, 8));
        setBorder(new EmptyBorder(10, 10, 10, 10));

        safeCheckButton.addActionListener(e -> updateCommandEnabled());
        pocButton.addActionListener(e -> updateCommandEnabled());
        collaboratorOob.addActionListener(e -> updateCommandEnabled());
        windowsPayload.addActionListener(e -> syncDefaultCommandForOs());
        followRedirects.setToolTipText("Follows 3xx redirects only when scheme, host, and port match the target.");
        updateCommandEnabled();

        add(buildHeader(), BorderLayout.NORTH);
        add(buildContent(), BorderLayout.CENTER);
        add(buildFooter(), BorderLayout.SOUTH);
    }

    public ScanOptions currentOptions() {
        ScanOptions options = new ScanOptions();
        options.setPath(pathField.getText().trim());
        options.setMode(safeCheckButton.isSelected() ? ScanOptions.Mode.SAFE_CHECK : ScanOptions.Mode.POC_REDIRECT);
        options.setWindowsPayload(windowsPayload.isSelected());
        options.setFollowRedirects(followRedirects.isSelected());
        options.setExtraHeaders(parseHeaders(headersArea.getText()));
        options.setCommand(commandField.getText());
        options.setUseCollaborator(collaboratorOob.isSelected());
        options.setCollaboratorWaitSeconds((Integer) collaboratorWait.getValue());
        return options;
    }

    public void populateFromRequest(IHttpRequestResponse message) {
        if (message == null) {
            return;
        }
        IRequestInfo info = helpers.analyzeRequest(message);
        URL url = info.getUrl();
        if (url != null) {
            String base = url.getProtocol() + "://" + url.getHost();
            int port = url.getPort();
            if (port != -1 && ((url.getProtocol().equalsIgnoreCase("http") && port != 80)
                    || (url.getProtocol().equalsIgnoreCase("https") && port != 443))) {
                base += ":" + port;
            }
            targetField.setText(base);
            String file = (url.getFile() == null || url.getFile().isEmpty()) ? "/" : url.getFile();
            pathField.setText(file);
            appendLog("Loaded target from selection: " + base + file);
        }
    }

    public void runManualScan() {
        String rawTarget = targetField.getText().trim();
        if (rawTarget.isEmpty()) {
            JOptionPane.showMessageDialog(this, "Enter a target URL or host first.", "Missing target", JOptionPane.WARNING_MESSAGE);
            return;
        }
        IHttpService service = buildService(rawTarget);
        if (service == null) {
            JOptionPane.showMessageDialog(this, "Could not parse target. Use forms like https://example.com", "Invalid target", JOptionPane.ERROR_MESSAGE);
            return;
        }

        ScanOptions options = currentOptions();
        appendLog("Launching scan against " + renderService(service) + options.getPath() + " (" + options.getMode() + ")");
        activeManualScans.incrementAndGet();
        setBusy(true);

        executor.submit(() -> {
            // Catch all exceptions so failures surface in the Burp output tab
            // and the UI is never left permanently in a busy state.
            try {
                ScanResult result = scanner.scan(service, options.getPath(), options);
                scanner.reportIssueIfVulnerable(result);
                SwingUtilities.invokeLater(() -> {
                    activeManualScans.decrementAndGet();
                    renderResult(result);
                });
            } catch (Exception ex) {
                callbacks.printError("React2Shell manual scan failed: " + ex.getMessage());
                SwingUtilities.invokeLater(() -> {
                    activeManualScans.decrementAndGet();
                    setBusy(activeManualScans.get() > 0);
                    appendLog("[error] Scan threw an unexpected exception: " + ex.getMessage());
                });
            }
        });
    }

    public void renderScanResult(ScanResult result) {
        SwingUtilities.invokeLater(() -> renderResult(result));
    }

    public void shutdown() {
        executor.shutdownNow();
        // Also shut down the scanner's ScheduledExecutorService so Collaborator
        // polling tasks don't outlive the extension.
        scanner.shutdown();
    }

    private void renderResult(ScanResult result) {
        boolean stillBusy = activeManualScans.get() > 0;
        setBusy(stillBusy);
        if (result == null) {
            statusLabel.setText(stillBusy ? "Scanning..." : "Scan failed");
            return;
        }
        String prefix;
        if (result.isErrored()) {
            prefix = "[error] ";
        } else if (result.isVulnerable()) {
            prefix = "[vulnerable] ";
        } else {
            prefix = "[clean] ";
        }
        StringBuilder sb = new StringBuilder();
        sb.append(prefix).append(result.getMessage())
          .append(result.getStatusCode() > 0 ? " | status " + result.getStatusCode() : " | no response")
          .append(" | ").append(result.getDurationMs()).append(" ms");
        if (result.getEvidence() != null) {
            sb.append(" | evidence: ").append(result.getEvidence());
        }
        appendLog(sb.toString());
        statusLabel.setText(stillBusy ? sb.toString() + " (scan running...)" : sb.toString());
    }

    private IHttpService buildService(String input) {
        ParsedTarget parsed = parseTarget(input);
        if (parsed == null) {
            return null;
        }
        try {
            return helpers.buildHttpService(parsed.host, parsed.port, parsed.https);
        } catch (Exception e) {
            return null;
        }
    }

    public static ParsedTarget parseTarget(String input) {
        if (input == null) {
            return null;
        }
        String trimmed = input.trim();
        if (trimmed.isEmpty()) {
            return null;
        }
        String lower = trimmed.toLowerCase(Locale.ROOT);
        String normalized;
        if (lower.contains("://")) {
            if (!lower.startsWith("http://") && !lower.startsWith("https://")) {
                return null;
            }
            normalized = trimmed;
        } else {
            normalized = "https://" + trimmed;
        }
        try {
            URI uri = new URI(normalized).parseServerAuthority();
            String scheme = uri.getScheme();
            if (scheme == null
                    || (!"http".equalsIgnoreCase(scheme) && !"https".equalsIgnoreCase(scheme))) {
                return null;
            }
            String host = uri.getHost();
            if (host == null || host.isEmpty() || uri.getRawUserInfo() != null) {
                return null;
            }
            if (!VALID_HOST_PATTERN.matcher(host).matches()) {
                return null;
            }
            boolean https = "https".equalsIgnoreCase(scheme);
            int port = uri.getPort();
            if (port == -1) {
                port = https ? 443 : 80;
            }
            if (port < 1 || port > 65535) {
                return null;
            }
            return new ParsedTarget(host, port, https);
        } catch (Exception e) {
            return null;
        }
    }

    public static final class ParsedTarget {
        public final String host;
        public final int port;
        public final boolean https;

        ParsedTarget(String host, int port, boolean https) {
            this.host = host;
            this.port = port;
            this.https = https;
        }
    }

    private JPanel buildHeader() {
        JPanel panel = new JPanel(new BorderLayout());
        panel.setBorder(new EmptyBorder(6, 6, 6, 6));

        JLabel title = new JLabel("React2Shell RCE Scanner and Validator");
        title.setFont(title.getFont().deriveFont(Font.BOLD, 14f));

        JLabel subtitle = new JLabel("Detects React Server Components unsafe deserialization (Next.js / RSC).");
        subtitle.setFont(subtitle.getFont().deriveFont(Font.PLAIN, 12f));

        JPanel text = new JPanel();
        text.setLayout(new BoxLayout(text, BoxLayout.Y_AXIS));
        text.add(title);
        text.add(Box.createVerticalStrut(2));
        text.add(subtitle);

        panel.add(text, BorderLayout.CENTER);
        return panel;
    }

    private JComponent buildContent() {
        JPanel wrapper = new JPanel(new BorderLayout(0, 8));
        wrapper.add(buildFormPanel(), BorderLayout.NORTH);
        wrapper.add(buildLogPanel(), BorderLayout.CENTER);
        return wrapper;
    }

    private JPanel buildFormPanel() {
        JPanel form = new JPanel();
        form.setLayout(new BoxLayout(form, BoxLayout.Y_AXIS));
        form.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createTitledBorder("Scan settings"),
                new EmptyBorder(6, 6, 6, 6)
        ));

        form.add(buildFormRow("Target", targetField, "e.g. https://example.com"));
        form.add(buildFormRow("Path", pathField, "e.g. /"));
        form.add(buildFormRow("Command", commandField, "Used in PoC redirect check (leave blank for OS default)"));
        form.add(buildModeRow());
        form.add(buildOptionsRow());
        form.add(buildCollaboratorRow());
        form.add(buildHeadersRow());
        form.add(buildRunRow());
        return form;
    }

    private JPanel buildFormRow(String label, JTextField field, String hint) {
        JPanel row = new JPanel(new BorderLayout(8, 0));
        row.setBorder(new EmptyBorder(6, 0, 0, 0));
        JLabel lbl = new JLabel(label);
        lbl.setPreferredSize(new Dimension(70, 24));
        field.setToolTipText(hint);
        row.add(lbl, BorderLayout.WEST);
        row.add(field, BorderLayout.CENTER);
        return row;
    }

    private JPanel buildModeRow() {
        JPanel row = new JPanel(new GridLayout(1, 3, 10, 0));
        row.setBorder(new EmptyBorder(6, 0, 0, 0));
        ButtonGroup group = new ButtonGroup();
        group.add(safeCheckButton);
        group.add(pocButton);
        safeCheckButton.setSelected(true);

        row.add(safeCheckButton);
        row.add(pocButton);
        row.add(windowsPayload);
        return row;
    }

    private JPanel buildOptionsRow() {
        JPanel row = new JPanel(new GridLayout(1, 2, 10, 0));
        row.setBorder(new EmptyBorder(6, 0, 0, 0));
        row.add(followRedirects);
        row.add(new JLabel("")); // spacer
        return row;
    }

    private JPanel buildCollaboratorRow() {
        JPanel row = new JPanel(new BorderLayout());
        row.setBorder(new EmptyBorder(6, 0, 0, 0));

        JPanel left = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        left.add(collaboratorOob);

        JPanel right = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        right.add(new JLabel("Wait (s):"));
        collaboratorWait.setPreferredSize(new Dimension(60, 24));
        right.add(collaboratorWait);

        row.add(left, BorderLayout.WEST);
        row.add(right, BorderLayout.EAST);
        return row;
    }

    private JPanel buildHeadersRow() {
        JPanel row = new JPanel(new BorderLayout());
        row.setBorder(new EmptyBorder(6, 0, 0, 0));
        headersArea.setLineWrap(true);
        headersArea.setWrapStyleWord(true);
        row.add(new JLabel("Extra headers (one per line):"), BorderLayout.NORTH);
        row.add(new JScrollPane(headersArea), BorderLayout.CENTER);
        return row;
    }

    private JPanel buildRunRow() {
        JPanel row = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        JButton scanButton = new JButton("Run scan");
        scanButton.addActionListener(e -> runManualScan());
        row.add(scanButton);
        return row;
    }

    private JPanel buildLogPanel() {
        JPanel row = new JPanel(new BorderLayout());
        row.setBorder(new EmptyBorder(10, 0, 0, 0));
        logArea.setEditable(false);
        logArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        logArea.setLineWrap(true);
        logArea.setWrapStyleWord(true);
        row.add(new JLabel("Activity"), BorderLayout.NORTH);
        row.add(new JScrollPane(logArea), BorderLayout.CENTER);
        JButton clear = new JButton("Clear log");
        clear.addActionListener(e -> logArea.setText(""));
        row.add(clear, BorderLayout.SOUTH);
        return row;
    }

    private JPanel buildFooter() {
        JPanel footer = new JPanel(new BorderLayout());
        footer.setBorder(new EmptyBorder(4, 0, 0, 0));
        statusLabel.setFont(statusLabel.getFont().deriveFont(Font.PLAIN, 12f));
        footer.add(statusLabel, BorderLayout.WEST);
        return footer;
    }

    private void appendLog(String text) {
        logArea.append(text + "\n");
        logArea.setCaretPosition(logArea.getDocument().getLength());
    }

    private void setBusy(boolean busy) {
        statusLabel.setText(busy ? "Scanning..." : "Ready");
        setCursor(Cursor.getPredefinedCursor(busy ? Cursor.WAIT_CURSOR : Cursor.DEFAULT_CURSOR));
    }

    private Map<String, String> parseHeaders(String input) {
        Map<String, String> map = new LinkedHashMap<>();
        if (input == null || input.trim().isEmpty()) {
            return map;
        }
        String[] lines = input.split("\\r?\\n");
        for (String line : lines) {
            int idx = line.indexOf(':');
            if (idx <= 0) {
                continue;
            }
            String key = line.substring(0, idx).trim();
            String value = line.substring(idx + 1).trim();
            if (!key.isEmpty()) {
                map.put(key, value);
            }
        }
        return map;
    }

    private String renderService(IHttpService service) {
        String scheme = service.getProtocol();
        String host = service.getHost();
        int port = service.getPort();
        boolean standard = (scheme.equalsIgnoreCase("https") && port == 443)
                || (scheme.equalsIgnoreCase("http") && port == 80);
        return scheme + "://" + host + (standard ? "" : ":" + port);
    }

    private void syncDefaultCommandForOs() {
        String current = commandField.getText().trim();
        if (windowsPayload.isSelected()) {
            if (current.equals(ScanOptions.DEFAULT_UNIX_COMMAND)) {
                commandField.setText(ScanOptions.DEFAULT_WINDOWS_COMMAND);
            }
        } else {
            if (current.equals(ScanOptions.DEFAULT_WINDOWS_COMMAND)) {
                commandField.setText(ScanOptions.DEFAULT_UNIX_COMMAND);
            }
        }
    }

    private void updateCommandEnabled() {
        boolean pocSelected = pocButton.isSelected();
        commandField.setEnabled(pocSelected);
        commandField.setToolTipText("Executed on target when PoC redirect mode is selected.");
        collaboratorOob.setEnabled(pocSelected);
        collaboratorWait.setEnabled(pocSelected && collaboratorOob.isSelected());
    }
}
