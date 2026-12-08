package integration;

import burp.api.montoya.MontoyaApi;
import logic.Calculator;
import ui.CalculatorPanel;

public class BurpIntegration {

    private final MontoyaApi api;

    public BurpIntegration(MontoyaApi api) {
        this.api = api;
    }

    public void register() {

        api.extension().setName("Integer Calculator");

        Calculator calculator = new Calculator();
        CalculatorPanel panel = new CalculatorPanel(calculator);

        // Applies Burp's UI styling
        api.userInterface().applyThemeToComponent(panel);
        api.userInterface().registerSuiteTab("Calculator", panel);

        api.logging().logToOutput("Integer Calculator loaded.");
    }
}
