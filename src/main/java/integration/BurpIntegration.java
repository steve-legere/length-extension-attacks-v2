package integration;

import burp.api.montoya.MontoyaApi;
import logic.Calculator;
import ui.CalculatorPanel;

/**
 * Manages the registration and integration of application components with Burp Suite through the
 * Montoya API.
 *
 * <p>Acts as the application's composition root, responsible for instantiating components,
 * injecting dependencies, registering user interface components, and logging initialization status.
 *
 * <p>This class isolates Burp-specific functionality from the application logic and user interface
 * implementations.
 */
public class BurpIntegration {

    private final MontoyaApi api;

    /**
     * Creates a Burp integration instance using the supplied Montoya API.
     *
     * @param api the Montoya API instance provided by Burp Suite
     */
    public BurpIntegration(MontoyaApi api) {
        this.api = api;
    }

    /**
     * Initializes and registers the extension's application components with Burp Suite.
     *
     * <p>Configures the extension name, instantiates application dependencies, applies Burp's
     * visual theme, registers the extension's user interface, and logs successful initialization.
     *
     * <p>Intended to be called once during extension initialization.
     */
    public void register() {

        api.extension().setName("Integer Calculator");

        // Instantiate application components and inject dependencies.
        Calculator calculator = new Calculator();
        CalculatorPanel panel = new CalculatorPanel(calculator);

        // Apply Burp's visual theme before registering the suite tab.
        api.userInterface().applyThemeToComponent(panel);
        api.userInterface().registerSuiteTab("Calculator", panel);

        api.logging().logToOutput("Integer Calculator loaded.");
    }
}
