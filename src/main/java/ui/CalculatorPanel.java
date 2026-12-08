package ui;

import java.awt.*;
import javax.swing.*;
import logic.Calculator;

public class CalculatorPanel extends JPanel {

    private final Calculator calculator;

    private final JTextField input1 = new JTextField(10);
    private final JTextField input2 = new JTextField(10);
    private final JButton submitButton = new JButton("Add");
    private final JLabel resultLabel = new JLabel("Result: ");

    public CalculatorPanel(Calculator calculator) {
        this.calculator = calculator;

        initializeComponents();
        registerEventHandlers();
    }

    private void initializeComponents() {
        setLayout(new FlowLayout(FlowLayout.LEFT));

        add(new JLabel("First integer:"));
        add(input1);

        add(new JLabel("Second integer:"));
        add(input2);

        add(submitButton);
        add(resultLabel);
    }

    private void registerEventHandlers() {
        submitButton.addActionListener(event -> calculate());
    }

    private void calculate() {
        try {
            int a = Integer.parseInt(input1.getText().trim());
            int b = Integer.parseInt(input2.getText().trim());

            int result = calculator.add(a, b);

            resultLabel.setText("Result v2: " + result);

        } catch (NumberFormatException e) {
            resultLabel.setText("Invalid integer input");

        } catch (ArithmeticException e) {
            resultLabel.setText("Integer overflow");
        }
    }
}
