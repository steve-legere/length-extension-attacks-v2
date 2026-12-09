package ui;

import java.awt.*;
import javax.swing.*;
import logic.Calculator;

/**
 * Provides a Swing-based user interface for integer addition.
 *
 * <p>Collects user input, validates integer representations, delegates arithmetic operations to the
 * calculator component, and displays calculation results or error messages.
 *
 * <p>This panel serves as a proof-of-concept for the extension's graphical user interface and has
 * no direct dependency on the Burp Suite Montoya API.
 *
 * @see Calculator
 */
public class CalculatorPanel extends JPanel {

    private final Calculator calculator;

    private final JTextField input1 = new JTextField(10);
    private final JTextField input2 = new JTextField(10);
    private final JButton submitButton = new JButton("Add");
    private final JLabel resultLabel = new JLabel("Result: ");

    /**
     * Creates a calculator panel using the supplied application logic.
     *
     * <p>The calculator dependency is supplied externally to maintain separation between
     * presentation and application logic.
     *
     * @param calculator the calculator component responsible for performing arithmetic operations
     */
    public CalculatorPanel(Calculator calculator) {
        this.calculator = calculator;

        initializeComponents();
        registerEventHandlers();
    }

    /**
     * Configures the panel layout and adds the graphical components required for integer input,
     * calculation submission, and result presentation.
     */
    private void initializeComponents() {
        setLayout(new FlowLayout(FlowLayout.LEFT));

        add(new JLabel("First integer:"));
        add(input1);

        add(new JLabel("Second integer:"));
        add(input2);

        add(submitButton);
        add(resultLabel);
    }

    /** Registers the event listeners responsible for handling user interactions with the panel. */
    private void registerEventHandlers() {
        submitButton.addActionListener(event -> calculate());
    }

    /**
     * Processes the supplied integer inputs and displays the result.
     *
     * <p>Leading and trailing whitespace is removed before parsing. Arithmetic operations are
     * delegated to the calculator component.
     *
     * <p>Invalid or out-of-range integer representations and arithmetic overflow are handled by
     * displaying appropriate error messages rather than propagating exceptions to the Swing event
     * handler.
     *
     * <p>Invoked on the Swing Event Dispatch Thread through the submit button's action listener.
     */
    private void calculate() {
        try {
            int a = Integer.parseInt(input1.getText().trim());
            int b = Integer.parseInt(input2.getText().trim());

            int result = calculator.add(a, b);

            resultLabel.setText("Result: " + result);

        } catch (NumberFormatException e) {
            resultLabel.setText("Invalid integer input");

        } catch (ArithmeticException e) {
            resultLabel.setText("Integer overflow");
        }
    }
}
