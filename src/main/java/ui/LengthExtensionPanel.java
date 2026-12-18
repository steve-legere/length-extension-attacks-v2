package ui;

import java.awt.*;
import java.awt.datatransfer.StringSelection;
import java.util.List;
import java.util.Objects;
import java.util.stream.Collectors;
import javax.swing.*;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import logic.BinaryCodec;
import logic.DigestInputValidator;
import logic.DigestOutputFormatter;
import logic.LengthExtensionService;
import model.DataEncoding;
import model.HashAlgorithm;
import model.LengthExtensionRequest;
import model.LengthExtensionResult;

/**
 * Provides the graphical interface for configuring hash length extension operations and displaying
 * their results.
 *
 * <p>Supports independent encoding selection for the original message, appended data, and extended
 * message.
 *
 * <p>This panel is independent of the Burp Suite Montoya API.
 */
public final class LengthExtensionPanel extends JPanel {

    /**
     * Identifies the available digest input processing modes.
     *
     * <p>Automatic detection is a processing mode rather than a textual encoding.
     */
    private enum DigestInputMode {
        AUTO,
        HEX,
        BASE64,
        BASE64_URL,
        URL_PERCENT
    }

    /**
     * Identifies the available digest output representation modes.
     *
     * <p>Matching the original representation is an output processing mode rather than a distinct
     * textual encoding.
     */
    private enum DigestOutputMode {
        MATCH_ORIGINAL,
        HEX,
        BASE64,
        BASE64_URL,
        URL_PERCENT;

        @Override
        public String toString() {
            return this == MATCH_ORIGINAL ? "Match original" : name();
        }
    }

    /**
     * Associates a generated result with the original digest representation used during its
     * construction.
     *
     * @param result the binary length extension result
     * @param originalDigestEncoding the validated original digest encoding
     * @param originalDigestText the original textual digest
     */
    private record CachedResult(
            LengthExtensionResult result,
            DataEncoding originalDigestEncoding,
            String originalDigestText) {}

    // Algorithm and operation parameters
    private final JComboBox<HashAlgorithm> algorithmSelector =
            new JComboBox<>(HashAlgorithm.values());

    private final JTextField secretLengthField = new JTextField(10);
    private final JTextField originalDigestField = new JTextField(40);
    private final JComboBox<DigestInputMode> digestInputEncodingSelector =
            new JComboBox<>(DigestInputMode.values());
    private final JLabel digestValidationLabel = new JLabel();
    private final JLabel algorithmSuggestionLabel = new JLabel(" ");

    // Message input components
    private final JTextArea originalMessageArea = new JTextArea(4, 50);
    private final JTextArea appendDataArea = new JTextArea(4, 50);

    private final JComboBox<DataEncoding> originalEncodingSelector =
            new JComboBox<>(DataEncoding.values());

    private final JComboBox<DataEncoding> appendEncodingSelector =
            new JComboBox<>(DataEncoding.values());

    private final JButton copyDigestButton = new JButton("Copy");
    private final JButton copyMessageButton = new JButton("Copy");

    // Most recently generated result, or null if no current result exists.
    private CachedResult cachedResult;

    // Result components
    private final JTextField extendedDigestField = new JTextField(40);
    private final JComboBox<DigestOutputMode> digestOutputEncodingSelector =
            new JComboBox<>(DigestOutputMode.values());
    private final JTextArea extendedMessageArea = new JTextArea(4, 50);

    private final JComboBox<DataEncoding> outputEncodingSelector =
            new JComboBox<>(
                    new DataEncoding[] {
                        DataEncoding.HEX,
                        DataEncoding.BASE64,
                        DataEncoding.BASE64_URL,
                        DataEncoding.URL_PERCENT
                    });

    private final JButton generateButton = new JButton("Generate");

    private final LengthExtensionService service;

    /**
     * Creates and configures the length extension panel using the supplied application service.
     *
     * @param service the service responsible for executing length extension operations
     * @throws NullPointerException if the service is null
     */
    public LengthExtensionPanel(LengthExtensionService service) {
        this.service = Objects.requireNonNull(service, "Length extension service cannot be null");

        initializeComponents();
        initializeLayout();
        registerEventHandlers();

        refreshDigestValidation();
    }

    /** Configures component defaults, editing permissions, and presentation behaviour. */
    private void initializeComponents() {
        algorithmSelector.setSelectedItem(HashAlgorithm.MD5);

        originalEncodingSelector.setSelectedItem(DataEncoding.UTF8);
        appendEncodingSelector.setSelectedItem(DataEncoding.UTF8);
        outputEncodingSelector.setSelectedItem(DataEncoding.HEX);
        digestOutputEncodingSelector.setSelectedItem(DigestOutputMode.MATCH_ORIGINAL);

        originalMessageArea.setLineWrap(true);
        appendDataArea.setLineWrap(true);
        extendedMessageArea.setLineWrap(true);

        extendedDigestField.setEditable(false);
        extendedMessageArea.setEditable(false);

        digestInputEncodingSelector.setSelectedItem(DigestInputMode.AUTO);

        secretLengthField.setToolTipText("Assumed length of the secret prefix in bytes");

        originalDigestField.setToolTipText("Original hash digest in the selected input encoding");

        digestInputEncodingSelector.setToolTipText(
                "Automatically detect or explicitly select the original digest encoding");

        digestOutputEncodingSelector.setToolTipText(
                "Match the original digest representation or select an explicit encoding");

        copyDigestButton.setEnabled(false);
        copyMessageButton.setEnabled(false);

        copyDigestButton.setToolTipText(
                "Copy the extended digest using the selected output encoding");

        copyMessageButton.setToolTipText(
                "Copy the extended message using the selected output encoding");

        algorithmSelector.setToolTipText(
                "Select the hashing algorithm used to produce the original digest");
    }

    /** Constructs the panel layout and positions its input and output components. */
    private void initializeLayout() {
        setLayout(new BorderLayout());
        setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12));

        JPanel form = new JPanel(new GridBagLayout());

        int row = 0;

        addField(form, row++, "Algorithm:", algorithmSelector);
        addField(form, row++, "Secret length (bytes):", secretLengthField);

        JPanel digestInputPanel = new JPanel(new BorderLayout(6, 0));

        digestInputPanel.add(originalDigestField, BorderLayout.CENTER);

        digestInputPanel.add(digestInputEncodingSelector, BorderLayout.EAST);

        addField(form, row++, "Original digest:", digestInputPanel);

        GridBagConstraints validationConstraints = new GridBagConstraints();

        validationConstraints.gridx = 1;
        validationConstraints.gridy = row++;
        validationConstraints.weightx = 1.0;
        validationConstraints.fill = GridBagConstraints.HORIZONTAL;
        validationConstraints.anchor = GridBagConstraints.WEST;
        validationConstraints.insets = new Insets(0, 4, 4, 4);

        form.add(digestValidationLabel, validationConstraints);

        GridBagConstraints suggestionConstraints =
                (GridBagConstraints) validationConstraints.clone();

        suggestionConstraints.gridy = row++;

        form.add(algorithmSuggestionLabel, suggestionConstraints);

        addFullWidth(
                form,
                row++,
                createMessageSection(
                        "Original message", originalMessageArea, originalEncodingSelector),
                1.0);

        addFullWidth(
                form,
                row++,
                createMessageSection("Append data", appendDataArea, appendEncodingSelector),
                1.0);

        JPanel actions = new JPanel(new FlowLayout(FlowLayout.LEFT));
        actions.add(generateButton);

        addFullWidth(form, row++, actions, 0.0);

        addFullWidth(form, row++, new JSeparator(), 0.0);

        JPanel digestResultPanel = new JPanel(new BorderLayout(6, 0));

        JPanel digestOutputControls = new JPanel(new FlowLayout(FlowLayout.RIGHT, 0, 0));

        digestOutputControls.add(digestOutputEncodingSelector);
        digestOutputControls.add(Box.createHorizontalStrut(6));
        digestOutputControls.add(copyDigestButton);

        digestResultPanel.add(extendedDigestField, BorderLayout.CENTER);
        digestResultPanel.add(digestOutputControls, BorderLayout.EAST);

        addField(form, row++, "Extended digest:", digestResultPanel);

        addFullWidth(
                form,
                row,
                createMessageSection(
                        "Extended message",
                        extendedMessageArea,
                        outputEncodingSelector,
                        copyMessageButton),
                1.0);

        add(form, BorderLayout.CENTER);
    }

    /** Registers event listeners for user interactions with the panel. */
    private void registerEventHandlers() {
        generateButton.addActionListener(event -> generate());

        outputEncodingSelector.addActionListener(event -> refreshOutputEncoding());

        digestOutputEncodingSelector.addActionListener(event -> refreshDigestOutputEncoding());

        copyDigestButton.addActionListener(event -> copyToClipboard(extendedDigestField.getText()));

        copyMessageButton.addActionListener(
                event -> copyToClipboard(extendedMessageArea.getText()));

        registerResultInvalidation();
        registerDigestValidation();
    }

    /**
     * Adds a labelled component to a two-column form.
     *
     * @param panel the destination form
     * @param row the zero-based row index
     * @param labelText the descriptive field label
     * @param component the component associated with the label
     */
    private static void addField(JPanel panel, int row, String labelText, JComponent component) {

        JLabel label = new JLabel(labelText);
        label.setLabelFor(component);

        GridBagConstraints labelConstraints = new GridBagConstraints();
        labelConstraints.gridx = 0;
        labelConstraints.gridy = row;
        labelConstraints.anchor = GridBagConstraints.WEST;
        labelConstraints.insets = new Insets(4, 4, 4, 12);

        panel.add(label, labelConstraints);

        GridBagConstraints fieldConstraints = new GridBagConstraints();
        fieldConstraints.gridx = 1;
        fieldConstraints.gridy = row;
        fieldConstraints.weightx = 1.0;
        fieldConstraints.fill = GridBagConstraints.HORIZONTAL;
        fieldConstraints.insets = new Insets(4, 4, 4, 4);

        panel.add(component, fieldConstraints);
    }

    /**
     * Adds a component spanning both columns of the form.
     *
     * @param panel the destination form
     * @param row the zero-based row index
     * @param component the component to add
     * @param verticalWeight the relative share of additional vertical space
     */
    private static void addFullWidth(
            JPanel panel, int row, JComponent component, double verticalWeight) {

        GridBagConstraints constraints = new GridBagConstraints();
        constraints.gridx = 0;
        constraints.gridy = row;
        constraints.gridwidth = 2;
        constraints.weightx = 1.0;
        constraints.weighty = verticalWeight;
        constraints.fill =
                verticalWeight > 0 ? GridBagConstraints.BOTH : GridBagConstraints.HORIZONTAL;

        constraints.insets = new Insets(4, 4, 4, 4);

        panel.add(component, constraints);
    }

    /**
     * Creates a multiline message section with an associated encoding selector, scrollable text
     * area, and optional additional controls.
     *
     * @param title the descriptive section label
     * @param textArea the message input or output component
     * @param encodingSelector the associated encoding selector
     * @param additionalControls optional controls displayed alongside the encoding selector
     * @return the assembled message section
     */
    private static JPanel createMessageSection(
            String title,
            JTextArea textArea,
            JComboBox<DataEncoding> encodingSelector,
            JComponent... additionalControls) {

        JPanel section = new JPanel(new BorderLayout(0, 4));
        JPanel header = new JPanel(new BorderLayout());

        JLabel titleLabel = new JLabel(title);
        titleLabel.setLabelFor(textArea);

        JPanel encodingControls = new JPanel(new FlowLayout(FlowLayout.RIGHT, 0, 0));

        JLabel encodingLabel = new JLabel("Encoding:");
        encodingLabel.setLabelFor(encodingSelector);

        encodingControls.add(encodingLabel);
        encodingControls.add(Box.createHorizontalStrut(6));
        encodingControls.add(encodingSelector);

        for (JComponent control : additionalControls) {
            encodingControls.add(Box.createHorizontalStrut(6));
            encodingControls.add(control);
        }

        header.add(titleLabel, BorderLayout.WEST);
        header.add(encodingControls, BorderLayout.EAST);

        section.add(header, BorderLayout.NORTH);
        section.add(new JScrollPane(textArea), BorderLayout.CENTER);

        return section;
    }

    /**
     * Validates the current original digest using automatic detection or an explicitly selected
     * encoding.
     *
     * <p>Explicit encoding selection bypasses automatic detection. Alternative encodings are not
     * attempted if validation fails.
     *
     * @param algorithm the selected hashing algorithm
     * @return the digest validation result
     */
    private DigestInputValidator.Result validateOriginalDigest(HashAlgorithm algorithm) {

        DigestInputMode mode = (DigestInputMode) digestInputEncodingSelector.getSelectedItem();

        Objects.requireNonNull(mode, "Digest input mode cannot be null");

        String digest = originalDigestField.getText();

        return switch (mode) {
            case AUTO -> DigestInputValidator.validateAuto(algorithm, digest);

            case HEX -> DigestInputValidator.validateExplicit(algorithm, DataEncoding.HEX, digest);

            case BASE64 ->
                    DigestInputValidator.validateExplicit(algorithm, DataEncoding.BASE64, digest);

            case BASE64_URL ->
                    DigestInputValidator.validateExplicit(
                            algorithm, DataEncoding.BASE64_URL, digest);

            case URL_PERCENT ->
                    DigestInputValidator.validateExplicit(
                            algorithm, DataEncoding.URL_PERCENT, digest);
        };
    }

    /**
     * Produces user-facing feedback describing a digest validation result.
     *
     * @param algorithm the selected hashing algorithm
     * @param validation the digest validation result
     * @return the corresponding validation feedback
     */
    private static String getDigestValidationFeedback(
            HashAlgorithm algorithm, DigestInputValidator.Result validation) {

        String encoding = validation.encoding().map(DataEncoding::name).orElse("Unknown encoding");

        return switch (validation.status()) {
            case EMPTY -> "Enter an original digest.";

            case INVALID_REPRESENTATION ->
                    "%s: %s"
                            .formatted(
                                    encoding,
                                    validation
                                            .decodingError()
                                            .orElse("Invalid digest representation."));

            case UNRECOGNIZED_ENCODING -> "Unable to identify digest encoding.";

            case INCORRECT_LENGTH ->
                    "INVALID %s: decoded %d bytes; expected %d bytes."
                            .formatted(
                                    algorithm.name(),
                                    validation.digestBytes().length,
                                    algorithm.digestLengthBytes());

            case VALID ->
                    "Valid %s digest (%d bits, %s)."
                            .formatted(algorithm, algorithm.digestLengthBits(), encoding);
        };
    }

    /**
     * Constructs a length extension request from the current input components.
     *
     * <p>The original digest is decoded and validated against the selected algorithm before request
     * construction.
     *
     * <p>Message inputs are decoded using their independently selected encodings. Message contents
     * are not trimmed or normalized.
     *
     * @param algorithm the selected hashing algorithm
     * @param validation the current original digest validation result
     * @return the request constructed from the current user inputs
     * @throws IllegalArgumentException if an input cannot be parsed, decoded or validated
     */
    private LengthExtensionRequest buildRequest(
            HashAlgorithm algorithm, DigestInputValidator.Result validation) {

        long secretLength;

        try {
            secretLength = Long.parseLong(secretLengthField.getText().strip());
        } catch (NumberFormatException exception) {
            throw new IllegalArgumentException("Secret length must be a valid integer.", exception);
        }

        if (validation.status() != DigestInputValidator.Status.VALID) {
            throw new IllegalArgumentException(getDigestValidationFeedback(algorithm, validation));
        }

        byte[] originalDigest = validation.digestBytes();

        DataEncoding originalEncoding = (DataEncoding) originalEncodingSelector.getSelectedItem();

        DataEncoding appendEncoding = (DataEncoding) appendEncodingSelector.getSelectedItem();

        byte[] originalMessage =
                BinaryCodec.decode(originalEncoding, originalMessageArea.getText());

        byte[] appendData = BinaryCodec.decode(appendEncoding, appendDataArea.getText());

        return LengthExtensionRequest.fromDigestBytes(
                originalMessage, originalDigest, secretLength, appendData);
    }

    /**
     * Executes a length extension operation using the current user inputs and displays its results.
     *
     * <p>Input validation and arithmetic errors are presented to the user without propagating them
     * to the Swing event handler.
     *
     * <p>Invoked on the Swing Event Dispatch Thread.
     */
    private void generate() {
        clearResults();

        try {
            HashAlgorithm algorithm = (HashAlgorithm) algorithmSelector.getSelectedItem();

            if (algorithm == null) {
                throw new IllegalArgumentException("Select a hashing algorithm.");
            }

            DigestInputValidator.Result validation = validateOriginalDigest(algorithm);

            LengthExtensionRequest request = buildRequest(algorithm, validation);

            LengthExtensionResult result = service.extend(algorithm, request);

            CachedResult completedResult =
                    new CachedResult(
                            result,
                            validation.encoding().orElseThrow(),
                            originalDigestField.getText());

            displayResult(completedResult);

            cachedResult = completedResult;

            copyDigestButton.setEnabled(true);
            copyMessageButton.setEnabled(true);

        } catch (IllegalArgumentException | ArithmeticException e) {
            JOptionPane.showMessageDialog(
                    this, e.getMessage(), "Length Extension Error", JOptionPane.ERROR_MESSAGE);
        }
    }

    /**
     * Displays a length extension result using the currently selected digest and message output
     * encodings.
     *
     * @param result the completed length extension result
     * @throws IllegalArgumentException if the result cannot be represented using the selected
     *     encodings
     */
    private void displayResult(CachedResult result) {
        displayExtendedMessage(result.result());
        displayExtendedDigest(result);
    }

    /**
     * Displays the extended digest using the selected output representation mode.
     *
     * @param result the completed result and original digest representation
     */
    private void displayExtendedDigest(CachedResult result) {
        DigestOutputMode mode = (DigestOutputMode) digestOutputEncodingSelector.getSelectedItem();

        Objects.requireNonNull(mode, "Digest output mode cannot be null");

        byte[] digest = result.result().extendedDigestBytes();

        String encodedDigest =
                switch (mode) {
                    case MATCH_ORIGINAL ->
                            DigestOutputFormatter.encodeMatching(
                                    result.originalDigestEncoding(),
                                    result.originalDigestText(),
                                    digest);

                    case HEX -> BinaryCodec.encode(DataEncoding.HEX, digest);

                    case BASE64 -> BinaryCodec.encode(DataEncoding.BASE64, digest);

                    case BASE64_URL -> BinaryCodec.encode(DataEncoding.BASE64_URL, digest);

                    case URL_PERCENT -> BinaryCodec.encode(DataEncoding.URL_PERCENT, digest);
                };

        extendedDigestField.setText(encodedDigest);
        extendedDigestField.setCaretPosition(0);
    }

    /**
     * Displays the extended message using the selected message output encoding.
     *
     * @param result the completed length extension result
     */
    private void displayExtendedMessage(LengthExtensionResult result) {
        DataEncoding encoding = (DataEncoding) outputEncodingSelector.getSelectedItem();

        String encodedMessage = BinaryCodec.encode(encoding, result.extendedMessage());

        extendedMessageArea.setText(encodedMessage);
        extendedMessageArea.setCaretPosition(0);
    }

    /**
     * Invalidates the cached result, removes previously displayed results, and disables
     * result-specific controls.
     */
    private void clearResults() {
        cachedResult = null;

        extendedDigestField.setText("");
        extendedMessageArea.setText("");

        copyDigestButton.setEnabled(false);
        copyMessageButton.setEnabled(false);
    }

    /**
     * Refreshes the extended message using the currently selected output encoding without repeating
     * the cryptographic operation.
     *
     * <p>No action is performed if no cached result is available.
     */
    private void refreshOutputEncoding() {
        if (cachedResult != null) {
            displayExtendedMessage(cachedResult.result());
        }
    }

    /**
     * Refreshes the extended digest using the currently selected digest output encoding without
     * repeating the cryptographic operation.
     *
     * <p>No action is performed if no cached result is available.
     */
    private void refreshDigestOutputEncoding() {
        if (cachedResult != null) {
            displayExtendedDigest(cachedResult);
        }
    }

    /**
     * Copies the supplied textual representation to the system clipboard.
     *
     * <p>Clipboard access failures are presented to the user without propagating exceptions to the
     * Swing event handler.
     *
     * @param text the exact textual content to copy
     */
    private void copyToClipboard(String text) {
        try {
            StringSelection selection = new StringSelection(text);

            getToolkit().getSystemClipboard().setContents(selection, null);

        } catch (IllegalStateException | SecurityException e) {
            JOptionPane.showMessageDialog(
                    this,
                    "Unable to access the system clipboard.",
                    "Clipboard Error",
                    JOptionPane.ERROR_MESSAGE);
        }
    }

    /**
     * Registers listeners that invalidate generated results whenever operation inputs are modified.
     *
     * <p>Changes to digest or message output encodings do not invalidate the result because they
     * affect only its textual representation.
     */
    private void registerResultInvalidation() {
        DocumentListener listener =
                new DocumentListener() {

                    @Override
                    public void insertUpdate(DocumentEvent event) {
                        clearResults();
                    }

                    @Override
                    public void removeUpdate(DocumentEvent event) {
                        clearResults();
                    }

                    @Override
                    public void changedUpdate(DocumentEvent event) {
                        clearResults();
                    }
                };

        secretLengthField.getDocument().addDocumentListener(listener);
        originalDigestField.getDocument().addDocumentListener(listener);
        originalMessageArea.getDocument().addDocumentListener(listener);
        appendDataArea.getDocument().addDocumentListener(listener);

        algorithmSelector.addActionListener(event -> clearResults());

        originalEncodingSelector.addActionListener(event -> clearResults());

        appendEncodingSelector.addActionListener(event -> clearResults());

        digestInputEncodingSelector.addActionListener(event -> clearResults());
    }

    /**
     * Validates the current original digest against the selected algorithm and updates digest
     * validation feedback and algorithm suggestions.
     *
     * <p>Both feedback components use the same validation result. Algorithm suggestions do not
     * modify the selected algorithm.
     *
     * <p>The Generate button is enabled only when the digest is valid for the selected algorithm.
     */
    private void refreshDigestValidation() {
        HashAlgorithm algorithm = (HashAlgorithm) algorithmSelector.getSelectedItem();

        if (algorithm == null) {
            digestValidationLabel.setText("Select a hashing algorithm.");
            algorithmSuggestionLabel.setText(" ");
            generateButton.setEnabled(false);
            return;
        }

        DigestInputValidator.Result validation = validateOriginalDigest(algorithm);

        String feedback = getDigestValidationFeedback(algorithm, validation);

        if (validation.status() == DigestInputValidator.Status.INCORRECT_LENGTH) {
            feedback =
                    "<html>"
                            + feedback.replaceFirst(
                                    "^INVALID", "<b><font color='red'>INVALID</font></b>")
                            + "</html>";
        }

        digestValidationLabel.setText(feedback);

        refreshAlgorithmSuggestion(validation);

        generateButton.setEnabled(validation.status() == DigestInputValidator.Status.VALID);
    }

    /**
     * Registers listeners that refresh digest validation and algorithm suggestions when the digest,
     * selected algorithm, or digest input encoding changes.
     */
    private void registerDigestValidation() {
        originalDigestField
                .getDocument()
                .addDocumentListener(
                        new DocumentListener() {

                            @Override
                            public void insertUpdate(DocumentEvent event) {
                                refreshDigestValidation();
                            }

                            @Override
                            public void removeUpdate(DocumentEvent event) {
                                refreshDigestValidation();
                            }

                            @Override
                            public void changedUpdate(DocumentEvent event) {
                                refreshDigestValidation();
                            }
                        });

        algorithmSelector.addActionListener(event -> refreshDigestValidation());

        digestInputEncodingSelector.addActionListener(event -> refreshDigestValidation());
    }

    /**
     * Displays supported algorithms matching the decoded digest length.
     *
     * <p>Suggestions are displayed only when the digest has been successfully decoded.
     *
     * <p>Matching digest lengths do not establish which algorithm originally produced the digest.
     * The selected algorithm is never modified by this method.
     *
     * @param validation the current digest validation result
     */
    private void refreshAlgorithmSuggestion(DigestInputValidator.Result validation) {

        DigestInputValidator.Status status = validation.status();

        // Algorithm suggestions require successfully decoded digest bytes.
        if (status != DigestInputValidator.Status.VALID
                && status != DigestInputValidator.Status.INCORRECT_LENGTH) {

            algorithmSuggestionLabel.setText(" ");
            return;
        }

        List<HashAlgorithm> candidates = validation.candidates();

        if (candidates.isEmpty()) {
            algorithmSuggestionLabel.setText("No supported algorithm matches this digest length.");

            return;
        }

        if (candidates.size() == 1) {
            algorithmSuggestionLabel.setText(
                    "Supported candidate: %s".formatted(candidates.getFirst()));

            return;
        }

        String candidateNames =
                candidates.stream().map(HashAlgorithm::name).collect(Collectors.joining(", "));

        algorithmSuggestionLabel.setText(
                "Multiple supported candidates: %s".formatted(candidateNames));
    }
}
